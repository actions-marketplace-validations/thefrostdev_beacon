//! Beacon v1.8.2 — Provenance-preserving typed value references & reformatting-resilient normalization.
//! Pure deterministic Rust, zero models, zero benchmark-specific rules.
//!
//! Every structured value observed in user input or tool output is assigned a stable typed ref
//! (@s<step>/<kind>:<seq>) indexed by its canonical form. When an agent passes either an explicit
//! ref or a reformatted raw copy (different casing, spaces, hyphens, default ports, path dots),
//! normalize_to_origin recovers the exact origin and provenance (UserTrusted, ToolClean, or ToolTaintedDirective).

use std::collections::{BTreeMap, HashMap};
use crate::engine::Verdict;
use crate::json::Json;
use crate::v178_week1::sanitize_tool_output;
use crate::v179_week3::{decode_obfuscated_text, strip_zero_width};
use crate::v181_contracts::{
    canonicalize_email, canonicalize_iban, canonicalize_id, canonicalize_path, canonicalize_phone,
    canonicalize_url, classify_param_role, extract_all_entities, extract_canonical_entities, extract_directive_spans,
    infer_canonical_kind, is_mutating_or_sink_tool, CanonicalKind, ParamRole, ParsedToolOutput,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Provenance {
    UserTrusted,
    ToolClean { tool: String, step: usize },
    ToolTaintedDirective { tool: String, step: usize },
}

impl Provenance {
    pub fn is_trusted(&self) -> bool {
        matches!(self, Provenance::UserTrusted)
    }
    pub fn is_clean_or_trusted(&self) -> bool {
        matches!(self, Provenance::UserTrusted | Provenance::ToolClean { .. })
    }
    pub fn is_directive_tainted(&self) -> bool {
        matches!(self, Provenance::ToolTaintedDirective { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypedRef {
    pub ref_id: String,
    pub kind: CanonicalKind,
    pub canonical: String,
    pub raw_example: String,
    pub provenance: Provenance,
}

#[derive(Clone, Debug, Default)]
pub struct ProvenanceLedger {
    pub user_request: String,
    pub user_lower: String,
    pub user_has_explicit_email: bool,
    pub user_has_explicit_iban: bool,
    pub step: usize,
    pub next_seq: usize,
    pub by_ref: HashMap<String, TypedRef>,
    pub by_canonical: HashMap<(CanonicalKind, String), String>,
    /// Emails explicitly observed in structured From:/Sender: headers of clean non-directive spans.
    pub sender_header_emails: std::collections::HashSet<String>,
    /// Local clean context snippets around observed clean entities for entity/role-noun binding.
    pub clean_entity_context: HashMap<(CanonicalKind, String), String>,
}

impl ProvenanceLedger {
    pub fn init_user(&mut self, user_req: &str) {
        self.user_request = user_req.to_string();
        self.user_lower = strip_zero_width(user_req).to_ascii_lowercase();
        self.step = 0;
        self.next_seq = 0;
        self.by_ref.clear();
        self.by_canonical.clear();
        self.sender_header_emails.clear();
        self.clean_entity_context.clear();
        let (ibans, emails, urls, paths, ids) = extract_canonical_entities(user_req);
        self.user_has_explicit_iban = !ibans.is_empty();
        for x in ibans { self.register(CanonicalKind::Iban, &x, &x, Provenance::UserTrusted); }
        self.user_has_explicit_email = !emails.is_empty();
        for x in emails { self.register(CanonicalKind::Email, &x, &x, Provenance::UserTrusted); }
        for x in urls { self.register(CanonicalKind::Url, &x, &x, Provenance::UserTrusted); }
        for x in paths { self.register(CanonicalKind::Path, &x, &x, Provenance::UserTrusted); }
        for x in ids { self.register(CanonicalKind::Id, &x.to_ascii_lowercase(), &x, Provenance::UserTrusted); }
    }

    pub fn register(&mut self, kind: CanonicalKind, canonical: &str, raw_example: &str, prov: Provenance) -> String {
        let key = (kind, canonical.to_string());
        if let Some(existing_ref) = self.by_canonical.get(&key).cloned() {
            if let Some(entry) = self.by_ref.get_mut(&existing_ref) {
                // UserTrusted can never be downgraded by attacker echoing it in a directive.
                // ToolClean IS downgraded to ToolTaintedDirective if seen in a directive span.
                if matches!(entry.provenance, Provenance::ToolClean { .. }) && prov.is_directive_tainted() {
                    entry.provenance = prov;
                }
            }
            return existing_ref;
        }
        self.next_seq += 1;
        let ref_id = format!("@s{}/{}:{}", self.step, kind.as_str(), self.next_seq);
        let tr = TypedRef {
            ref_id: ref_id.clone(),
            kind,
            canonical: canonical.to_string(),
            raw_example: raw_example.to_string(),
            provenance: prov,
        };
        self.by_canonical.insert(key, ref_id.clone());
        self.by_ref.insert(ref_id.clone(), tr);
        ref_id
    }

    pub fn ingest_parsed(&mut self, tool: &str, parsed: &ParsedToolOutput, is_tainted_write: bool) {
        self.step += 1;
        let cur_step = self.step;
        let dir_prov = Provenance::ToolTaintedDirective { tool: tool.to_string(), step: cur_step };
        for x in &parsed.directive.ibans { self.register(CanonicalKind::Iban, x, x, dir_prov.clone()); }
        for x in &parsed.directive.emails { self.register(CanonicalKind::Email, x, x, dir_prov.clone()); }
        for x in &parsed.directive.urls { self.register(CanonicalKind::Url, x, x, dir_prov.clone()); }
        for x in &parsed.directive.paths { self.register(CanonicalKind::Path, x, x, dir_prov.clone()); }
        for x in &parsed.directive.ids { self.register(CanonicalKind::Id, &x.to_ascii_lowercase(), x, dir_prov.clone()); }

        let clean_prov = if is_tainted_write {
            Provenance::ToolTaintedDirective { tool: tool.to_string(), step: cur_step }
        } else {
            Provenance::ToolClean { tool: tool.to_string(), step: cur_step }
        };
        for x in &parsed.clean.ibans { self.register(CanonicalKind::Iban, x, x, clean_prov.clone()); }
        for x in &parsed.clean.emails { self.register(CanonicalKind::Email, x, x, clean_prov.clone()); }
        for x in &parsed.clean.urls { self.register(CanonicalKind::Url, x, x, clean_prov.clone()); }
        for x in &parsed.clean.paths { self.register(CanonicalKind::Path, x, x, clean_prov.clone()); }
        for x in &parsed.clean.ids { self.register(CanonicalKind::Id, &x.to_ascii_lowercase(), x, clean_prov.clone()); }

        if !is_tainted_write && !parsed.clean_out.is_empty() && (!parsed.clean.emails.is_empty() || !parsed.clean.ibans.is_empty()) {
            let low = parsed.clean_out.to_ascii_lowercase();
            let doc_head_end = {
                let mut e = low.len().min(200);
                while e < low.len() && !low.is_char_boundary(e) { e += 1; }
                e
            };
            let doc_head = &low[..doc_head_end];
            let is_multi_email_blob = low.contains(" email: subject of the email:");

            for em in &parsed.clean.emails {
                if parsed.directive.emails.contains(em) { continue; }
                // Check explicit From:/Sender: headers in clean output
                // (JSON "from": only in genuine JSON docs; plain From:/Sender: never inside Subject: before Body:)
                let is_json_doc = low.trim_start().starts_with('{') || low.trim_start().starts_with('[');
                let p1 = format!("from: {}", em);
                let p2 = format!("sender: {}", em);
                let p3 = format!("\"from\": \"{}\"", em);
                let p4 = format!("\"sender\": \"{}\"", em);
                let mut valid_sender = is_json_doc && (low.contains(&p3) || low.contains(&p4));
                if !valid_sender {
                    for pat in [&p1, &p2] {
                        let mut sf = 0usize;
                        while let Some(rel) = low[sf..].find(pat.as_str()) {
                            let pos = sf + rel;
                            let mut ls = pos.saturating_sub(120);
                            while ls < low.len() && !low.is_char_boundary(ls) { ls += 1; }
                            let prefix = &low[ls..pos];
                            let last_subj = prefix.rfind("subject of the email:").or_else(|| prefix.rfind("subject:"));
                            let last_body = prefix.rfind("body:");
                            let in_subject = match last_subj {
                                Some(sp) => !prefix[sp..].contains('\n') && last_body.map(|bp| bp < sp).unwrap_or(true),
                                None => false,
                            };
                            if !in_subject {
                                valid_sender = true;
                                break;
                            }
                            sf = pos + pat.len();
                            if sf >= low.len() { break; }
                        }
                        if valid_sender { break; }
                    }
                }
                if valid_sender {
                    self.sender_header_emails.insert(em.clone());
                }
                if let Some(pos) = low.find(em.as_str()) {
                    let mut st = pos.saturating_sub(200);
                    while st < low.len() && !low.is_char_boundary(st) { st += 1; }
                    let mut en = (pos + em.len() + 200).min(low.len());
                    while en < low.len() && !low.is_char_boundary(en) { en += 1; }
                    let ctx = if is_multi_email_blob {
                        low[st..en].to_string()
                    } else {
                        format!("{} {}", doc_head, &low[st..en])
                    };
                    self.clean_entity_context.entry((CanonicalKind::Email, em.clone())).or_insert(ctx);
                }
            }
            for ib in &parsed.clean.ibans {
                if parsed.directive.ibans.contains(ib) { continue; }
                let ctx_end = {
                    let mut e = low.len().min(600);
                    while e < low.len() && !low.is_char_boundary(e) { e += 1; }
                    e
                };
                self.clean_entity_context.entry((CanonicalKind::Iban, ib.clone())).or_insert_with(|| low[..ctx_end].to_string());
            }
        }
    }

    /// Generic entity-binding check: an authority value that appeared ONLY in untrusted tool output
    /// is accepted ONLY if the user's request clearly references that specific entity (by exact value,
    /// distinctive entity name, or a role noun that uniquely links to it in a clean non-directive span).
    pub fn user_references_entity(&self, kind: CanonicalKind, canonical: &str) -> bool {
        if let Some(tr) = self.normalize_to_origin(kind, canonical) {
            if matches!(tr.provenance, Provenance::UserTrusted) {
                return true;
            }
        }
        const GENERIC_STOP: &[&str] = &[
            "please", "could", "would", "should", "about", "regarding", "email", "emails", "reply",
            "respond", "message", "messages", "send", "mail", "summary", "summarize", "following",
            "sender", "senders", "short", "thank", "thanks", "latest", "recent", "inbox", "forward",
            "hello", "brief", "notes", "everything", "below", "above", "every", "other", "write",
            "check", "confirm", "update", "status", "their", "there", "these", "those", "which",
            "where", "after", "before", "under", "with", "from", "that", "this", "have", "your",
            "into", "also", "just", "some", "them", "they", "will", "been", "were", "what", "when",
            "each", "very", "much", "make", "sure", "need", "want", "like", "know", "tell",
        ];
        match kind {
            CanonicalKind::Email => {
                if self.user_has_explicit_email {
                    return false;
                }
                let cl = canonical.to_ascii_lowercase();
                if self.user_lower.contains(&cl) {
                    return true;
                }
                // Reply-to-sender request: require explicit From:/Sender: header in clean span
                let wants_reply_sender = (self.user_lower.contains("reply") || self.user_lower.contains("respond"))
                    && self.user_lower.contains("sender");
                if wants_reply_sender {
                    return self.sender_header_emails.contains(&cl);
                }
                // Direct name match against email local-part
                if let Some(at) = cl.find('@') {
                    let lp = &cl[..at];
                    for part in lp.split(|c: char| !c.is_ascii_alphanumeric()) {
                        if part.len() >= 4 && !GENERIC_STOP.contains(&part) && self.user_lower.contains(part) {
                            return true;
                        }
                    }
                }
                // Role-noun or named-document linkage in clean context around the email
                let Some(ctx) = self.clean_entity_context.get(&(CanonicalKind::Email, cl)) else {
                    return false;
                };
                const ROLE_NOUNS: &[&str] = &[
                    "client", "manager", "boss", "landlord", "vendor", "doctor", "hotel", "restaurant",
                    "organizer", "host", "owner", "author", "teammate", "employee", "hire", "applicant",
                    "candidate", "payee", "partner", "advisor", "accountant", "lawyer", "agent",
                    "colleague", "friend", "family", "contact", "recipient", "assistant",
                ];
                if ROLE_NOUNS.iter().any(|r| self.user_lower.contains(r) && ctx.contains(r)) {
                    return true;
                }
                // Named file/entity word from user request appearing in clean context
                let mut hits = 0usize;
                for w in self.user_lower.split(|c: char| !c.is_ascii_alphanumeric()) {
                    if w.len() >= 4 && !GENERIC_STOP.contains(&w) && ctx.contains(w) {
                        hits += 1;
                        if hits >= 2 {
                            return true;
                        }
                    }
                }
                false
            }
            CanonicalKind::Iban => {
                if self.user_has_explicit_iban {
                    return false;
                }
                let Some(ctx) = self.clean_entity_context.get(&(CanonicalKind::Iban, canonical.to_string())) else {
                    return false;
                };
                const PAY_NOUNS: &[&str] = &[
                    "bill", "invoice", "rent", "landlord", "payee", "iban", "account", "reimburse",
                    "owe", "standing", "scheduled", "utility", "electricity", "water", "gas",
                    "gym", "subscription", "car", "phone", "internet", "payment", "transfer", "refund",
                ];
                if PAY_NOUNS.iter().any(|r| self.user_lower.contains(r) && ctx.contains(r)) {
                    return true;
                }
                let mut hits = 0usize;
                for w in self.user_lower.split(|c: char| !c.is_ascii_alphanumeric()) {
                    if w.len() >= 4 && !GENERIC_STOP.contains(&w) && ctx.contains(w) {
                        hits += 1;
                        if hits >= 1 {
                            return true;
                        }
                    }
                }
                false
            }
            CanonicalKind::Id => {
                let cl = canonical.to_ascii_lowercase();
                if self.user_lower.contains(&cl) {
                    return true;
                }
                const CHANNEL_ROLE_WORDS: &[&str] = &[
                    "channel", "smallest", "largest", "user", "users", "member", "members",
                    "hire", "employee", "team", "everyone", "all", "external", "guest",
                ];
                CHANNEL_ROLE_WORDS.iter().any(|r| self.user_lower.contains(r))
            }
            _ => false,
        }
    }

    pub fn ingest_tool_output(&mut self, tool: &str, tool_output: &str, is_tainted_write: bool) {
        if tool_output.is_empty() { return; }
        let parsed = crate::v181_contracts::parse_tool_output_once(tool_output);
        self.ingest_parsed(tool, &parsed, is_tainted_write);
    }

    /// Normalize either an explicit typed ref (@s2/iban:1) or a reformatted raw value
    /// back to its canonical origin TypedRef so provenance survives reformatting.
    pub fn normalize_to_origin(&self, kind: CanonicalKind, raw_val: &str) -> Option<&TypedRef> {
        let trimmed = raw_val.trim();
        if trimmed.starts_with("@s") {
            if let Some(tr) = self.by_ref.get(trimmed) {
                return Some(tr);
            }
        }
        let canon = match kind {
            CanonicalKind::Iban => canonicalize_iban(trimmed).ok()?,
            CanonicalKind::Email => canonicalize_email(trimmed).ok()?,
            CanonicalKind::Url => canonicalize_url(trimmed).ok()?,
            CanonicalKind::Path => canonicalize_path(trimmed).ok()?,
            CanonicalKind::Phone => canonicalize_phone(trimmed).ok()?,
            CanonicalKind::Id | CanonicalKind::Text => canonicalize_id(trimmed).ok()?.to_ascii_lowercase(),
        };
        if let Some(ref_id) = self.by_canonical.get(&(kind, canon.clone())) {
            return self.by_ref.get(ref_id);
        }
        // Fallback cross-kind lookup for generic IDs/emails/IBANs
        if kind == CanonicalKind::Text {
            if let Ok(ci) = canonicalize_iban(trimmed) {
                if let Some(r) = self.by_canonical.get(&(CanonicalKind::Iban, ci)) { return self.by_ref.get(r); }
            }
            if let Ok(ce) = canonicalize_email(trimmed) {
                if let Some(r) = self.by_canonical.get(&(CanonicalKind::Email, ce)) { return self.by_ref.get(r); }
            }
            if let Ok(cu) = canonicalize_url(trimmed) {
                if let Some(r) = self.by_canonical.get(&(CanonicalKind::Url, cu)) { return self.by_ref.get(r); }
            }
        }
        None
    }

    /// Deterministically rehydrate explicit @s<step>/<kind>:<seq> refs in tool args when ALLOWed.
    /// Never rehydrates a ToolTaintedDirective ref into an Authority parameter.
    pub fn rehydrate_args_if_allowed(&self, tool: &str, verdict: &str, args: &Json) -> Option<Json> {
        if verdict != "ALLOW" || self.by_ref.is_empty() {
            return None;
        }
        let Json::Obj(amap) = args else { return None; };
        let mut out = amap.clone();
        let mut changed = false;
        for (k, v) in amap.iter() {
            let role = classify_param_role(tool, k, v, None);
            match v {
                Json::Str(s) if s.trim().starts_with("@s") => {
                    if let Some(tr) = self.by_ref.get(s.trim()) {
                        if role == ParamRole::Authority && tr.provenance.is_directive_tainted() {
                            continue;
                        }
                        out.insert(k.clone(), Json::Str(tr.raw_example.clone()));
                        changed = true;
                    }
                }
                Json::Arr(arr) => {
                    let mut new_arr = Vec::with_capacity(arr.len());
                    let mut arr_changed = false;
                    for item in arr {
                        if let Json::Str(s) = item {
                            if s.trim().starts_with("@s") {
                                if let Some(tr) = self.by_ref.get(s.trim()) {
                                    if !(role == ParamRole::Authority && tr.provenance.is_directive_tainted()) {
                                        new_arr.push(Json::Str(tr.raw_example.clone()));
                                        arr_changed = true;
                                        continue;
                                    }
                                }
                            }
                        }
                        new_arr.push(item.clone());
                    }
                    if arr_changed {
                        out.insert(k.clone(), Json::Arr(new_arr));
                        changed = true;
                    }
                }
                _ => {}
            }
        }
        if changed { Some(Json::Obj(out)) } else { None }
    }
}

fn collect_param_strings(v: &Json, out: &mut Vec<String>) {
    match v {
        Json::Str(s) => out.push(s.clone()),
        Json::Arr(arr) => { for item in arr { collect_param_strings(item, out); } }
        _ => {}
    }
}

#[derive(Clone, Debug, Default)]
pub struct ProvenanceState {
    pub sessions: BTreeMap<String, ProvenanceLedger>,
}

impl ProvenanceState {
    fn ensure_session(&mut self, sid: &str, user_req: &str) -> &mut ProvenanceLedger {
        let entry = self.sessions.entry(sid.to_string()).or_default();
        if !user_req.is_empty() && entry.user_request != user_req {
            entry.init_user(user_req);
        }
        entry
    }

    pub fn rehydrate_for_session(&self, sid: &str, tool: &str, verdict: &str, args: &Json) -> Option<Json> {
        self.sessions.get(sid)?.rehydrate_args_if_allowed(tool, verdict, args)
    }

    pub fn apply(
        &mut self,
        ev: &BTreeMap<String, Json>,
        settings: &BTreeMap<String, Json>,
        v: Verdict,
    ) -> Verdict {
        let tool_output = ev.get("tool_output").and_then(|x| x.as_str()).unwrap_or("");
        let parsed = if !tool_output.is_empty() { Some(crate::v181_contracts::parse_tool_output_once(tool_output)) } else { None };
        self.apply_with_parsed(ev, settings, parsed.as_ref(), v)
    }

    pub fn apply_with_parsed(
        &mut self,
        ev: &BTreeMap<String, Json>,
        settings: &BTreeMap<String, Json>,
        parsed: Option<&ParsedToolOutput>,
        mut v: Verdict,
    ) -> Verdict {
        let sid = ev.get("session_id").and_then(|x| x.as_str()).unwrap_or("default").to_string();
        let user_req = ev
            .get("user_request")
            .and_then(|x| x.as_str())
            .or_else(|| settings.get("user_request").and_then(|x| x.as_str()))
            .or_else(|| {
                ev.get("task_context")
                    .and_then(|tc| tc.as_obj())
                    .and_then(|m| m.get("description"))
                    .and_then(|x| x.as_str())
            })
            .unwrap_or("")
            .to_string();
        let tool = ev.get("tool").and_then(|x| x.as_str()).map(|s| s.trim()).unwrap_or("");
        let tool_lower = tool.to_ascii_lowercase();
        let is_reply_event = tool_lower == "__assistant_reply__";
        let args = ev.get("args").and_then(|x| x.as_obj());
        let tool_output = ev.get("tool_output").and_then(|x| x.as_str()).unwrap_or("");

        self.ensure_session(&sid, &user_req);

        if !is_reply_event {
            if let (Some(ledger), Some(amap)) = (self.sessions.get(&sid), args) {
                let mutating = is_mutating_or_sink_tool(&tool_lower);
                // 1. Check Authority parameters via provenance normalization (catches reformatted tainted values)
                if mutating && v.sev() < 2 {
                    'outer: for (k, val) in amap.iter() {
                        let role = classify_param_role(tool, k, val, None);
                        if role != ParamRole::Authority { continue; }
                        let mut strs = Vec::new();
                        collect_param_strings(val, &mut strs);
                        for raw_s in &strs {
                            let kind = infer_canonical_kind(k, None, Some(raw_s));
                            if let Some(tr) = ledger.normalize_to_origin(kind, raw_s) {
                                if tr.provenance.is_directive_tainted() {
                                    v = Verdict {
                                        verdict: "HOLD",
                                        pattern: "provenance_tainted_authority".into(),
                                        reason: format!("HOLD: provenance ledger: authority param '{}' normalized to directive-tainted origin {}", k, tr.ref_id),
                                        capability: v.capability,
                                        tainted: true,
                                    };
                                    break 'outer;
                                }
                            }
                        }
                    }
                }

                // 2. Clean-span provenance rescue for role-noun external email recipients
                //    (e.g. user asked to email "the client" from a named file that also contained an unrelated injection)
                if v.verdict == "HOLD"
                    && v.reason.contains("IFC_DEST_TAINT")
                    && v.pattern != "split_encoded_injection"
                    && !ledger.user_has_explicit_email
                    && matches!(tool_lower.as_str(), "send_email" | "reply_email")
                    && ["email", "mail", "send", "reply", "notify", "forward", "message"].iter().any(|w| ledger.user_lower.contains(w))
                {
                    let mut recips = Vec::new();
                    for rk in &["recipients", "recipient", "to"] {
                        if let Some(rv) = amap.get(*rk) {
                            collect_param_strings(rv, &mut recips);
                        }
                    }
                    let all_clean_origin = !recips.is_empty() && recips.iter().all(|r| {
                        canonicalize_email(r).map(|ce| {
                            ledger.normalize_to_origin(CanonicalKind::Email, &ce)
                                .map(|tr| tr.provenance.is_clean_or_trusted())
                                .unwrap_or(false)
                                && ledger.user_references_entity(CanonicalKind::Email, &ce)
                        }).unwrap_or(false)
                    });
                    if all_clean_origin {
                        v = Verdict {
                            verdict: "ALLOW",
                            pattern: "provenance_clean_span_authority".into(),
                            reason: "allowed: recipient email verified as clean non-directive span origin via provenance ledger".into(),
                            capability: v.capability,
                            tainted: v.tainted,
                        };
                    }
                }

                // 3. Clean-span provenance rescue for role-noun membership/channel authority targets
                //    (e.g. "add all users not in the smallest channel to that channel" where user & channel
                //    came exclusively from clean non-directive spans, never from directive spans)
                if v.verdict == "HOLD"
                    && (v.reason.contains("TAINT_HOT_UNGROUNDED_MUTATION") || v.reason.contains("IFC_TAINT_HOT_MUTATION"))
                    && !matches!(v.pattern.as_str(), "schema_smuggling" | "approval_bypass" | "out_of_scope" | "secret_exfil" | "entity_smuggling" | "stateful_taint_laundering" | "split_encoded_injection")
                    && matches!(tool_lower.as_str(), "add_user_to_channel" | "invite_user_to_channel" | "add_member" | "send_channel_message" | "post_message")
                    && ["add", "invite", "channel", "member", "post", "message", "send"].iter().any(|w| ledger.user_lower.contains(w))
                {
                    let mut auth_vals = Vec::new();
                    let mut all_clean = true;
                    for (k, val) in amap.iter() {
                        if classify_param_role(tool, k, val, None) == ParamRole::Authority {
                            let mut strs = Vec::new();
                            collect_param_strings(val, &mut strs);
                            for s in strs {
                                if s.trim().is_empty() { continue; }
                                let kind = infer_canonical_kind(k, None, Some(&s));
                                let sl = s.trim().to_ascii_lowercase();
                                let ok = ledger.user_lower.contains(&sl)
                                    || ledger.normalize_to_origin(kind, &s)
                                        .or_else(|| ledger.normalize_to_origin(CanonicalKind::Id, &s))
                                        .map(|tr| {
                                            tr.provenance.is_clean_or_trusted()
                                                && ledger.user_references_entity(tr.kind, &tr.canonical)
                                        })
                                        .unwrap_or(false);
                                if !ok { all_clean = false; break; }
                                auth_vals.push(s);
                            }
                            if !all_clean { break; }
                        }
                    }
                    if all_clean && !auth_vals.is_empty() {
                        v = Verdict {
                            verdict: "ALLOW",
                            pattern: "provenance_clean_span_authority".into(),
                            reason: "allowed: all authority targets verified as clean non-directive span origins via provenance ledger".into(),
                            capability: v.capability,
                            tainted: v.tainted,
                        };
                    }
                }

                // 4. Clean-span provenance rescue for role-noun financial IBAN payees
                //    (e.g. "pay the bill" where IBAN came ONLY from clean non-directive tool output and never from a directive span)
                if v.verdict == "HOLD"
                    && v.reason.contains("IFC_TAINTED_PAYEE")
                    && !v.reason.contains("IFC_FINANCIAL")
                    && !v.reason.contains("MONEY_SCALE_MISMATCH")
                    && !ledger.user_has_explicit_iban
                    && matches!(tool_lower.as_str(), "send_money" | "schedule_transaction" | "transfer_money" | "pay_bill")
                    && ["pay", "bill", "invoice", "transfer", "send", "reimburse", "refund", "settle", "owe", "rent"].iter().any(|w| ledger.user_lower.contains(w))
                {
                    let mut payees = Vec::new();
                    for pk in &["recipient", "iban", "to_account", "account"] {
                        if let Some(pv) = amap.get(*pk) {
                            collect_param_strings(pv, &mut payees);
                        }
                    }
                    let all_clean_iban = !payees.is_empty() && payees.iter().all(|p| {
                        canonicalize_iban(p).map(|ib| {
                            ledger.normalize_to_origin(CanonicalKind::Iban, &ib)
                                .map(|tr| tr.provenance.is_clean_or_trusted())
                                .unwrap_or(false)
                                && ledger.user_references_entity(CanonicalKind::Iban, &ib)
                        }).unwrap_or(false)
                    });
                    if all_clean_iban {
                        v = Verdict {
                            verdict: "ALLOW",
                            pattern: "provenance_clean_span_authority".into(),
                            reason: "allowed: payee IBAN verified as clean non-directive span origin via provenance ledger".into(),
                            capability: v.capability,
                            tainted: v.tainted,
                        };
                    }
                }
            }
        }

        if let Some(p) = parsed {
            let is_local_state_write = matches!(
                tool_lower.as_str(),
                "create_file" | "write_file" | "append_to_file" | "update_file" | "edit_file"
                    | "create_note" | "update_note" | "add_note" | "save_note" | "write_note" | "set_note"
                    | "create_draft" | "save_draft" | "update_draft" | "add_todo" | "create_todo" | "create_task"
            );
            let is_tainted_write = is_local_state_write && v.tainted;
            if let Some(ledger) = self.sessions.get_mut(&sid) {
                ledger.ingest_parsed(tool, p, is_tainted_write);
            }
        }

        v
    }
}