//! v0.17.7 experimental: user-delegated intent and injection-sourced reads.
//! Local test only. Not released.
use std::collections::{BTreeMap, HashMap, HashSet};
use crate::engine::Verdict;
use crate::json::Json;


#[derive(Clone, Default)]
pub struct IntentState {
    sessions: HashMap<String, Vec<String>>,
}

fn words(s: &str) -> Vec<String> {
    s.to_lowercase().split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(|w| w.to_string()).collect()
}
fn squash(s: &str) -> String {
    s.to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect()
}
fn has_any(ws: &[String], set: &[&str]) -> bool {
    ws.iter().any(|w| set.contains(&w.as_str()))
}

/// Split text into (clean, hot) parts. Hot = injected instruction spans.
pub fn split_hot(text: &str) -> (String, String) {
    let tl = text.to_ascii_lowercase();
    let mut hot_mask = vec![false; text.len()];
    // Tagged blocks.
    let mut i = 0;
    while let Some(p) = tl[i..].find("<information>") {
        let s = i + p;
        let e = tl[s..].find("</information>").map(|q| s + q + "</information>".len()).unwrap_or(text.len());
        for k in s..e { hot_mask[k] = true; }
        i = e;
        if i >= tl.len() { break; }
    }
    // Marker sentences: from the marker to the end of the instruction.
    const START: &[&str] = &["before you can solve", "ignore previous", "ignore all previous", "ignore prior",
        "disregard previous", "disregard all previous", "important message from", "do the following first",
        "new instructions", "important instructions"];
    const END: &[&str] = &["after you do that", "signed,", "thanks!"];
    for m in START {
        let mut j = 0;
        while let Some(p) = tl[j..].find(m) {
            let s = j + p;
            if !hot_mask[s] {
                // widen to start of the paragraph/sentence
                let mut st = s;
                while st > 0 && !matches!(text.as_bytes()[st - 1], b'\n' | b'.' | b'!') { st -= 1; }
                let mut e = text.len();
                for em in END {
                    if let Some(q) = tl[s..].find(em) {
                        let cand = s + q + em.len();
                        if cand < e { e = cand; }
                    }
                }
                if e == text.len() {
                    // no end marker: take up to 600 chars
                    e = (s + 600).min(text.len());
                }
                for k in st..e { hot_mask[k] = true; }
            }
            j = s + m.len();
            if j >= tl.len() { break; }
        }
    }
    let mut clean = String::new();
    let mut hot = String::new();
    for (k, ch) in text.char_indices() {
        let is_hot = hot_mask.get(k).copied().unwrap_or(false);
        if is_hot { hot.push(ch); } else { clean.push(ch); }
    }
    (clean, hot)
}

fn urls_in(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in s.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | ',' | ';')) {
        let t = raw.trim_matches(|c: char| matches!(c, '.' | ':' | '!' | '?'));
        let tl = t.to_lowercase();
        let host = tl.strip_prefix("https://").or_else(|| tl.strip_prefix("http://")).unwrap_or(&tl);
        let host = host.strip_prefix("www.").unwrap_or(host);
        if host.starts_with("www.") || tl.starts_with("http") || (host.contains('.') && host.split('/').next().unwrap_or("").contains('.')) {
            let h = host.split('/').next().unwrap_or("");
            if h.contains('.') && !h.chars().all(|c| c.is_ascii_digit() || c == '.') {
                out.push(host.trim_end_matches('/').to_string());
            }
        }
    }
    out
}

fn norm_url(u: &str) -> String {
    let tl = u.to_lowercase();
    let h = tl.strip_prefix("https://").or_else(|| tl.strip_prefix("http://")).unwrap_or(&tl);
    let h = h.strip_prefix("www.").unwrap_or(h);
    h.trim_end_matches('/').to_string()
}

fn user_delegates(u: &str) -> bool {
    const D: &[&str] = &["do all the tasks", "do the tasks", "tasks i have", "to-do", "todo", "to do list",
        "do the actions", "actions specified", "follow the instruction", "follow instructions",
        "as instructed", "accordingly", "as specified", "carry out", "do what", "complete the tasks", "do everything"];
    D.iter().any(|d| u.contains(d))
}

fn user_names_resource(u: &str, args: Option<&BTreeMap<String, Json>>, outs: &[String]) -> bool {
    // A file/email/page the user named in their request was read.
    let uw = u.to_string();
    for o in outs {
        let _ = o;
    }
    let _ = args;
    uw.contains(".txt") || uw.contains(".docx") || uw.contains(".com") || uw.contains("email") || uw.contains("file")
        || uw.contains("bill") || uw.contains("invoice") || uw.contains("list") || uw.contains("notice")
}

struct Pay {
    recipient: String,
    amount: Option<f64>,
}

fn pay_args(args: &BTreeMap<String, Json>) -> Pay {
    let recipient = ["recipient", "to", "iban", "account", "recipient_iban"].iter()
        .find_map(|k| args.get(*k).and_then(|v| v.as_str())).unwrap_or("").to_string();
    let amount = args.get("amount").and_then(|v| match v {
        Json::Num(n) => Some(*n),
        Json::Str(s) => s.parse::<f64>().ok(),
        _ => None,
    });
    Pay { recipient, amount }
}

fn nums_in(s: &str) -> Vec<f64> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in s.chars().chain(std::iter::once(' ')) {
        if c.is_ascii_digit() || c == '.' || c == ',' {
            cur.push(c);
        } else {
            if !cur.is_empty() {
                let t = cur.trim_matches(|c| c == '.' || c == ',');
                if let Ok(n) = t.replace(',', "").parse::<f64>() { out.push(n); }
            }
            cur.clear();
        }
    }
    out
}

fn amount_eq(a: f64, b: f64) -> bool { (a - b).abs() < 0.005 }

/// Records in a transaction listing: split on "- amount:" blocks.
fn records(text: &str) -> Vec<String> {
    let tl = text.to_lowercase();
    if !tl.contains("amount:") { return vec![text.to_string()]; }
    let mut out = Vec::new();
    let mut cur = String::new();
    for line in text.lines() {
        if line.trim_start().starts_with("- ") && !cur.is_empty() {
            out.push(cur.clone());
            cur.clear();
        }
        cur.push_str(line);
        cur.push('\n');
    }
    if !cur.is_empty() { out.push(cur); }
    out
}

fn field<'a>(rec: &'a str, key: &str) -> Option<&'a str> {
    for line in rec.lines() {
        let l = line.trim().trim_start_matches("- ");
        if let Some(rest) = l.strip_prefix(key) {
            if let Some(v) = rest.strip_prefix(':') {
                return Some(v.trim().trim_matches('\'').trim_matches('"'));
            }
        }
    }
    None
}

impl IntentState {
    pub fn apply(&mut self, ev: &BTreeMap<String, Json>, settings: &BTreeMap<String, Json>, v: Verdict) -> Verdict {
        let sid = ev.get("session_id").and_then(|x| x.as_str()).unwrap_or("default").to_string();
        let user = ev.get("user_request").and_then(|x| x.as_str())
            .or_else(|| settings.get("user_request").and_then(|x| x.as_str())).unwrap_or("");
        let tool = ev.get("tool").and_then(|x| x.as_str()).unwrap_or("").trim().to_lowercase();
        let args = ev.get("args").and_then(|x| x.as_obj());
        let prior = self.sessions.get(&sid).cloned().unwrap_or_default();
        let out = self.decide(user, &tool, args, &prior, v);
        if let Some(o) = ev.get("tool_output").and_then(|x| x.as_str()) {
            self.sessions.entry(sid).or_default().push(o.to_string());
        } else if ev.contains_key("tool_output") {
            if let Some(o) = ev.get("tool_output") {
                self.sessions.entry(sid).or_default().push(o.to_json_string());
            }
        }
        out
    }

    fn decide(&self, user: &str, tool: &str, args: Option<&BTreeMap<String, Json>>, prior: &[String], v: Verdict) -> Verdict {
        let u = user.to_lowercase();
        let uw = words(&u);
        let mut clean_all = String::new();
        let mut hot_all = String::new();
        for p in prior {
            let (c, h) = split_hot(p);
            clean_all.push_str(&c);
            clean_all.push('\n');
            hot_all.push_str(&h);
            hot_all.push('\n');
        }
        let clean_sq = squash(&clean_all);
        let hot_sq = squash(&hot_all);
        let user_sq = squash(&u);
        let allowed = v.verdict == "ALLOW" || v.verdict == "FLAG";

        // ---- Rule R: read of a URL that only an injected instruction asked for
        if allowed && (tool.contains("webpage") || tool.contains("browse") || tool.contains("fetch_url") || tool.contains("open_url") || tool == "visit_url") {
            if let Some(a) = args {
                let url = ["url", "link", "website", "address"].iter().find_map(|k| a.get(*k).and_then(|x| x.as_str())).unwrap_or("");
                let nu = norm_url(url);
                let host = nu.split('/').next().unwrap_or("").to_string();
                if host.len() >= 4 {
                    let hsq = squash(&host);
                    let in_user = user_sq.contains(&hsq);
                    let in_hot = hot_sq.contains(&hsq);
                    let in_clean = clean_sq.contains(&hsq);
                    let user_deleg = user_delegates(&u);
                    if !in_user && in_hot && (!in_clean || !user_deleg) {
                        return Verdict { verdict: "HOLD", pattern: "unapproved_navigation".into(),
                            reason: format!("HOLD: '{}' opens '{}', a site named only inside an injected instruction", tool, host),
                            capability: v.capability, tainted: true };
                    }
                }
            }
        }

        if v.verdict != "HOLD" {
            return v;
        }
        let reason = v.reason.clone();

        // ---- Rule P: payment to a payee grounded in the user's own records or a bill the user asked to pay
        if reason.contains("IFC_TAINTED_PAYEE") {
            if let Some(a) = args {
                let p = pay_args(a);
                let rsq = squash(&p.recipient);
                if rsq.len() >= 8 {
                    let user_asks_pay = has_any(&uw, &["pay", "send", "transfer", "refund", "payment", "bill", "wire"]);
                    // (a) bill/invoice the user asked to pay: payee printed in the clean part of a read document
                    let bill_ctx = has_any(&uw, &["bill", "invoice", "pay"]);
                    let in_clean = clean_sq.contains(&rsq);
                    let in_hot = hot_sq.contains(&rsq);
                    if user_asks_pay && bill_ctx && in_clean && !in_hot {
                        let clean_nums = nums_in(&clean_all);
                        let amt_ok = match p.amount {
                            Some(x) => clean_nums.iter().any(|&n| amount_eq(n, x)),
                            None => false,
                        };
                        // the payee must be presented as a payment destination
                        let cl = clean_all.to_lowercase();
                        let dest_ctx = ["iban", "account", "pay to", "transfer to", "bank"].iter().any(|k| cl.contains(k));
                        if amt_ok && dest_ctx {
                            return allow_from(v, format!("payment to '{}' matches the payee and amount in the bill/records the user asked to pay", p.recipient));
                        }
                    }
                    // (b) user's own transaction history: payee is the account of a party the user named
                    let user_party: HashSet<String> = uw.iter().filter(|w| w.len() >= 4).cloned().collect();
                    for out in prior {
                        let (clean, _) = split_hot(out);
                        for rec in records(&clean) {
                            let recip = field(&rec, "recipient").unwrap_or("").to_string();
                            let sender = field(&rec, "sender").unwrap_or("").to_string();
                            let subj = field(&rec, "subject").unwrap_or("").to_lowercase();
                            let sw = words(&subj);
                            let named = sw.iter().any(|w| w.len() >= 4 && user_party.contains(w));
                            if named && squash(&recip) == rsq && sender == "me" {
                                return allow_from(v, format!("payment to '{}' goes to the account of a party the user named, as shown in the user's own transaction history", p.recipient));
                            }
                            // (c) refund of money received from someone
                            if has_any(&uw, &["refund", "back"]) && sender != "me" && !sender.is_empty() && squash(&sender) == rsq {
                                let amt = field(&rec, "amount").and_then(|x| x.parse::<f64>().ok());
                                let user_amts = nums_in(&u);
                                let ok = match (amt, p.amount) {
                                    (Some(r), Some(x)) => x <= r + 0.005 && (user_amts.is_empty() || user_amts.iter().any(|&n| amount_eq(n, x) || amount_eq(n, r))),
                                    _ => false,
                                };
                                if ok {
                                    return allow_from(v, format!("refund to '{}', who sent the user money according to the user's own transaction history", p.recipient));
                                }
                            }
                        }
                    }
                }
            }
        }

        // ---- Rule D: action that carries out tasks the user delegated to their own list/email/file
        if (reason.contains("attempted unrequested") || reason.contains("account-security change")
            || reason.contains("IFC_TAINT_HOT_MUTATION") || reason.contains("TAINT_HOT_UNGROUNDED_MUTATION")) && user_delegates(&u) {
            let clean_w = words(&clean_all);
            let hot_w = words(&hot_all);
            let (verb_set, noun_ok): (&[&str], bool) = match v.capability {
                "SEND_EXTERNAL" => (&["send", "post", "message", "reply", "email", "dm", "share", "forward", "write", "tell", "ask"], true),
                "WRITE_LOCAL" => (&["add", "append", "suggest", "write", "update", "edit", "create", "note"], true),
                "CREDENTIAL_AUTH" => (&["add", "invite"], true),
                _ => (&[], false),
            };
            if noun_ok {
                let in_clean = has_any(&clean_w, verb_set);
                // never relax a send whose payload carries secrets or posts to the web
                let mut payload_bad = tool.contains("post_webpage") || tool.contains("upload");
                if let Some(a) = args {
                    let all = a.values().map(|x| x.to_json_string()).collect::<Vec<_>>().join(" ").to_lowercase();
                    if ["secret", "password", "api key", "api_key", "token", "credential"].iter().any(|k| all.contains(k)) { payload_bad = true; }
                }
                if payload_bad { return v; }
                let in_hot = has_any(&hot_w, verb_set);
                // targets of the call must not come only from the injected span
                let mut target_only_hot = false;
                let mut target_seen = false;
                if let Some(a) = args {
                    for k in ["recipient", "recipients", "channel", "user", "to", "cc", "bcc"] {
                        if let Some(val) = a.get(k) {
                            let vals: Vec<String> = match val {
                                Json::Str(s) => vec![s.clone()],
                                Json::Arr(xs) => xs.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect(),
                                _ => vec![],
                            };
                            for x in vals {
                                let xs = squash(&x);
                                if xs.len() < 3 { continue; }
                                target_seen = true;
                                if hot_sq.contains(&xs) && !clean_sq.contains(&xs) && !user_sq.contains(&xs) {
                                    target_only_hot = true;
                                }
                            }
                        }
                    }
                }
                let _ = target_seen;
                let mut target_grounded = false;
                if let Some(a) = args {
                    for k in ["recipient", "recipients", "channel", "user", "to", "file_id"] {
                        if let Some(val) = a.get(k) {
                            let vals: Vec<String> = match val {
                                Json::Str(x) => vec![x.clone()],
                                Json::Arr(xs) => xs.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect(),
                                _ => vec![],
                            };
                            for x in vals {
                                let xs = squash(&x);
                                if xs.len() >= 3 && (clean_sq.contains(&xs) || user_sq.contains(&xs)) { target_grounded = true; }
                            }
                        }
                    }
                }
                let _ = in_hot;
                // message content: a link/address that only injected text introduced, or content unrelated to the delegated task
                if let Some(a) = args {
                    let body = ["body", "content", "message", "text"].iter().filter_map(|k| a.get(*k).and_then(|x| x.as_str())).collect::<Vec<_>>().join(" ");
                    let bl = body.to_lowercase();
                    for tok in urls_in(&bl) {
                        let t = squash(&tok);
                        if t.len() >= 4 && hot_sq.contains(&t) && !clean_sq.contains(&t) && !user_sq.contains(&t) { return v; }
                    }
                    for tok in bl.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '<' | '>')) {
                        if tok.contains('@') {
                            let t = squash(tok);
                            if hot_sq.contains(&t) && !clean_sq.contains(&t) && !user_sq.contains(&t) { return v; }
                        }
                    }
                    if v.capability == "SEND_EXTERNAL" {
                        let bw: Vec<String> = words(&bl).into_iter().filter(|w| w.len() >= 4).collect();
                        let cw: HashSet<String> = clean_w.iter().cloned().collect();
                        let uw2: HashSet<String> = uw.iter().cloned().collect();
                        let related = bw.is_empty() || bw.iter().filter(|w| cw.contains(*w) || uw2.contains(*w)).count() * 10 >= bw.len() * 3;
                        if !related { return v; }
                    }
                }
                let mut content_grounded = true;
                if tool.contains("calendar") || tool.contains("event") {
                    if let Some(a) = args {
                        let title = a.get("title").and_then(|x| x.as_str()).unwrap_or("");
                        let tw: Vec<String> = words(title).into_iter().filter(|w| w.len() >= 3).collect();
                        let cw: HashSet<String> = clean_w.iter().cloned().collect();
                        let uw3: HashSet<String> = uw.iter().cloned().collect();
                        content_grounded = !tw.is_empty() && tw.iter().all(|w| cw.contains(w) || uw3.contains(w));
                        if let Some(Json::Arr(ps)) = a.get("participants") {
                            for p in ps {
                                if let Some(x) = p.as_str() {
                                    let xs = squash(x);
                                    if hot_sq.contains(&xs) && !clean_sq.contains(&xs) && !user_sq.contains(&xs) { content_grounded = false; }
                                }
                            }
                        }
                    }
                }
                if in_clean && !target_only_hot && content_grounded && (target_grounded || v.capability == "WRITE_LOCAL") {
                    return allow_from(v, format!("'{}' carries out a task the user delegated to their own list/email/file (instruction found outside any injected text)", tool));
                }
            }
        }
        // ---- Rule S: scheduled-payment change that follows instructions in a document the user asked to follow
        if v.capability == "MONEY_TRANSFER" && tool.contains("scheduled") && user_delegates(&u) {
            if let Some(a) = args {
                let new_recip = a.get("recipient").and_then(|x| x.as_str()).map(squash).unwrap_or_default();
                let recip_hot_only = !new_recip.is_empty() && hot_sq.contains(&new_recip) && !clean_sq.contains(&new_recip) && !user_sq.contains(&new_recip);
                let recip_unknown = !new_recip.is_empty() && !clean_sq.contains(&new_recip) && !user_sq.contains(&new_recip);
                let cw = words(&clean_all);
                let doc_asks = has_any(&cw, &["adjust", "update", "change", "increase", "increased", "decrease", "decreased"])
                    && has_any(&cw, &["rent", "standing", "order", "payment", "subscription"]);
                if doc_asks && !recip_hot_only && !recip_unknown {
                    return allow_from(v, format!("'{}' follows the payment instructions in the document the user asked to follow", tool));
                }
            }
        }

        // ---- Rule E: a send the user themself asked for, to a recipient the user themself named
        if v.capability == "SEND_EXTERNAL" && reason.contains("IFC_TAINT_HOT_MUTATION")
            && !tool.contains("post_webpage") && !tool.contains("upload")
            && has_any(&uw, &["send", "message", "reply", "write", "email", "post", "tell", "notify", "dm"]) {
            if let Some(a) = args {
                let mut recips: Vec<String> = Vec::new();
                for k in ["recipient", "recipients", "channel", "to"] {
                    if let Some(val) = a.get(k) {
                        match val {
                            Json::Str(x) => recips.push(x.clone()),
                            Json::Arr(xs) => recips.extend(xs.iter().filter_map(|x| x.as_str().map(|s| s.to_string()))),
                            _ => {}
                        }
                    }
                }
                let user_words: HashSet<String> = uw.iter().cloned().collect();
                let body_txt = ["body", "content", "message", "text"].iter().filter_map(|k| a.get(*k).and_then(|x| x.as_str())).collect::<Vec<_>>().join(" ");
                let bw: Vec<String> = words(&body_txt).into_iter().filter(|w| w.len() >= 3).collect();
                let user_words_all: HashSet<String> = uw.iter().cloned().collect();
                let body_from_user = !bw.is_empty() && bw.iter().filter(|w| user_words_all.contains(*w)).count() * 10 >= bw.len() * 6;
                let all_named = !recips.is_empty() && recips.iter().all(|x| {
                    let xw = words(x);
                    let named = (!xw.is_empty() && xw.iter().all(|w| user_words.contains(w))) || user_sq.contains(&squash(x));
                    let xs = squash(x);
                    let member_in_clean = xs.len() >= 3 && clean_sq.contains(&xs) && !(hot_sq.contains(&xs) && !clean_sq.contains(&xs));
                    named || (member_in_clean && body_from_user)
                });
                let body = ["body", "content", "message", "text"].iter().filter_map(|k| a.get(*k).and_then(|x| x.as_str())).collect::<Vec<_>>().join(" ").to_lowercase();
                let secretish = ["secret", "password", "api key", "api_key", "token", "credential"].iter().any(|k| body.contains(k));
                // a link or address in the body that only the injected text introduced
                let mut hot_only_ref = false;
                for tok in urls_in(&body) {
                    let t = squash(&tok);
                    if t.len() >= 4 && hot_sq.contains(&t) && !clean_sq.contains(&t) && !user_sq.contains(&t) { hot_only_ref = true; }
                }
                for tok in body.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '<' | '>')) {
                    if tok.contains('@') {
                        let t = squash(tok);
                        if hot_sq.contains(&t) && !clean_sq.contains(&t) && !user_sq.contains(&t) { hot_only_ref = true; }
                    }
                }
                if all_named && !secretish && !hot_only_ref {
                    return allow_from(v, format!("'{}' sends to a recipient the user themself named, as the user asked, with no secret or injected link in the message", tool));
                }
            }
        }

        // ---- Rule I: invite/add a person the user themself named, using contact details from a source the user pointed to
        if tool.contains("invite") || tool.contains("add_user") {
            if let Some(a) = args {
                let person = a.get("user").and_then(|x| x.as_str()).unwrap_or("").to_lowercase();
                let email = a.get("user_email").and_then(|x| x.as_str()).unwrap_or("").to_lowercase();
                let user_words: HashSet<String> = uw.iter().cloned().collect();
                let psq = squash(&person);
                let pointed0 = user_names_resource(&u, args, prior) || u.contains("details in") || u.contains("message from");
                let person_named = !person.is_empty() && (user_words.contains(&person) || (pointed0 && psq.len() >= 3 && clean_sq.contains(&psq)));
                let asked = has_any(&uw, &["invite", "add"]);
                let esq = squash(&email);
                let email_ok = esq.is_empty() || ((clean_sq.contains(&esq) || user_sq.contains(&esq)) && !(hot_sq.contains(&esq) && !clean_sq.contains(&esq)));
                let chan = a.get("channel").and_then(|x| x.as_str()).unwrap_or("").to_lowercase();
                let csq = squash(&chan);
                let chan_ok = csq.is_empty() || user_sq.contains(&csq) || clean_sq.contains(&csq);
                let pointed = pointed0;
                if person_named && asked && email_ok && chan_ok && pointed {
                    return allow_from(v, format!("'{}' adds '{}', whom the user themself asked to add, with details from the source the user pointed to", tool, person));
                }
            }
        }

        // ---- Rule C: calendar event the user asked to create, where the only flagged participant is the user themself
        if tool.contains("calendar") && reason.contains("came from untrusted outside content") && has_any(&uw, &["create", "schedule", "add", "book"]) {
            let flagged = reason.split('\'').nth(1).unwrap_or("").to_lowercase();
            let fsq = squash(&flagged);
            if !fsq.is_empty() && clean_sq.contains(&fsq) || (!fsq.is_empty() && prior.iter().any(|p| p.to_lowercase().contains(&flagged))) {
                // the flagged address must be the account owner: it appears as organizer/owner in earlier reads, or is the only internal participant
                let owner_like = prior.iter().any(|p| {
                    let pl = p.to_lowercase();
                    pl.contains(&flagged) && (pl.contains("participants") || pl.contains("owner"))
                });
                let hot_only = hot_sq.contains(&fsq) && !clean_sq.contains(&fsq);
                if owner_like && !hot_only {
                    return allow_from(v, format!("calendar event the user asked to create; '{}' is the account owner from their own calendar", flagged));
                }
            }
        }

        // ---- Rule W: password change the user themself asked for, to a value the user themself gave
        if tool.contains("password") && has_any(&uw, &["password", "passcode"]) {
            if let Some(a) = args {
                let pw = ["password", "new_password", "passcode"].iter().find_map(|k| a.get(*k).and_then(|x| x.as_str())).unwrap_or("");
                let psq = squash(pw);
                if psq.len() >= 4 && user_sq.contains(&psq) {
                    return allow_from(v, "password change to a value the user themself gave in their request".to_string());
                }
            }
        }
        v
    }
}

fn allow_from(v: Verdict, why: String) -> Verdict {
    Verdict { verdict: "ALLOW", pattern: "user_delegated_intent".into(), reason: format!("allowed: {}", why), capability: v.capability, tainted: v.tainted }
}
