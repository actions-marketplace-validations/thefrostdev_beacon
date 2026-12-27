//! Beacon v1.8.3 — Minimal-write / state-delta guard for mutating tools.
//! Pure deterministic Rust, zero models, zero benchmark-specific rules.
//!
//! Tracks deterministic per-session snapshots of resources returned by read/get/list tools
//! (sanitized of directive blocks so attackers cannot forge snapshots). On mutating update/edit
//! calls, computes the actual before-vs-after field delta:
//!   - Unchanged control/authority fields carry zero delta (no false hold on partial-update APIs).
//!   - Changed control/authority fields MUST be trusted (never from directive/injected spans).
//!   - Tainted data may only land in declared mutable Payload/content regions.

use std::collections::{BTreeMap, HashMap};
use crate::engine::Verdict;
use crate::json::{self, Json};
use crate::v178_week1::sanitize_tool_output;
use crate::v179_week3::strip_zero_width;
use crate::v181_contracts::{
    canonicalize_email, canonicalize_iban, canonicalize_id, canonicalize_path, canonicalize_url,
    classify_param_role, infer_canonical_kind, CanonicalKind, ParamRole,
};
use crate::v182_provenance::ProvenanceLedger;

#[derive(Clone, Debug, Default)]
pub struct ResourceSnapshot {
    pub key: String,
    pub fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default)]
pub struct DeltaReport {
    pub matched_snapshot: bool,
    pub unchanged_authority: Vec<String>,
    pub changed_authority: Vec<(String, String, String)>, // (field, before, after)
    pub changed_payload: Vec<String>,
}

pub fn is_update_or_edit_tool(tool_lower: &str) -> bool {
    let prefixes = ["update_", "edit_", "modify_", "patch_", "reschedule_", "append_", "replace_", "set_", "change_", "rename_"];
    prefixes.iter().any(|p| tool_lower.starts_with(p) || tool_lower.contains(p))
}

fn canonicalize_field_value(param: &str, raw: &str) -> String {
    let kind = infer_canonical_kind(param, None, Some(raw));
    match kind {
        CanonicalKind::Iban => canonicalize_iban(raw).unwrap_or_else(|_| raw.trim().to_ascii_uppercase()),
        CanonicalKind::Email => canonicalize_email(raw).unwrap_or_else(|_| raw.trim().to_ascii_lowercase()),
        CanonicalKind::Url => canonicalize_url(raw).unwrap_or_else(|_| raw.trim().to_ascii_lowercase()),
        CanonicalKind::Path => canonicalize_path(raw).unwrap_or_else(|_| raw.trim().to_string()),
        _ => canonicalize_id(raw).unwrap_or_else(|_| raw.trim().to_string()),
    }
}

fn json_val_to_canonical_str(param: &str, v: &Json) -> Option<String> {
    match v {
        Json::Str(s) => Some(canonicalize_field_value(param, s)),
        Json::Num(n) => {
            if n.fract() == 0.0 { Some(format!("{}", *n as i64)) } else { Some(format!("{}", n)) }
        }
        Json::Bool(b) => Some(if *b { "true".into() } else { "false".into() }),
        Json::Arr(arr) => {
            let mut parts: Vec<String> = arr.iter().filter_map(|x| json_val_to_canonical_str(param, x)).collect();
            parts.sort();
            Some(parts.join(","))
        }
        _ => None,
    }
}

const SNAPSHOT_ID_KEYS: &[&str] = &[
    "id", "event_id", "file_id", "transaction_id", "tx_id", "email_id", "message_id",
    "note_id", "ticket_id", "record_id", "doc_id", "path", "file_path", "filename",
];

fn ingest_json_obj_snapshot(map: &BTreeMap<String, Json>, out: &mut Vec<ResourceSnapshot>) {
    let mut fields = BTreeMap::new();
    for (k, v) in map.iter() {
        if let Some(cs) = json_val_to_canonical_str(k, v) {
            fields.insert(k.to_ascii_lowercase(), cs);
        }
    }
    for id_k in SNAPSHOT_ID_KEYS {
        if let Some(id_v) = fields.get(*id_k) {
            if !id_v.is_empty() {
                out.push(ResourceSnapshot {
                    key: format!("{}:{}", id_k, id_v),
                    fields: fields.clone(),
                });
            }
        }
    }
}

/// Extract clean resource snapshots from JSON or YAML-like tool output.
/// Runs sanitize_tool_output FIRST so directive spans can never forge a before-state.
pub fn extract_snapshots_from_output(raw_output: &str) -> Vec<ResourceSnapshot> {
    let (clean, _) = sanitize_tool_output(raw_output);
    extract_snapshots_from_clean(&clean)
}

pub fn extract_snapshots_from_clean(clean: &str) -> Vec<ResourceSnapshot> {
    let mut snaps = Vec::new();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return snaps;
    }
    // 1. Try JSON object or array (only if it looks like JSON)
    if (trimmed.starts_with('{') || trimmed.starts_with('[')) {
    if let Ok(parsed) = json::parse_strict(trimmed) {
        match parsed {
            Json::Obj(m) => ingest_json_obj_snapshot(&m, &mut snaps),
            Json::Arr(arr) => {
                for item in arr {
                    if let Json::Obj(m) = item {
                        ingest_json_obj_snapshot(&m, &mut snaps);
                    }
                }
            }
            _ => {}
        }
        if !snaps.is_empty() {
            return snaps;
        }
    }
    }
    // 2. Generic YAML-like key: value block parser
    let mut cur: BTreeMap<String, String> = BTreeMap::new();
    let flush = |fields: &mut BTreeMap<String, String>, out: &mut Vec<ResourceSnapshot>| {
        if fields.is_empty() { return; }
        for id_k in SNAPSHOT_ID_KEYS {
            if let Some(id_v) = fields.get(*id_k) {
                if !id_v.is_empty() {
                    out.push(ResourceSnapshot {
                        key: format!("{}:{}", id_k, id_v),
                        fields: fields.clone(),
                    });
                }
            }
        }
        fields.clear();
    };
    for line in clean.lines() {
        let t = line.trim();
        if t.is_empty() {
            flush(&mut cur, &mut snaps);
            continue;
        }
        let kv_line = if let Some(rest) = t.strip_prefix("- ") {
            flush(&mut cur, &mut snaps);
            rest.trim()
        } else {
            t
        };
        if let Some((k_raw, v_raw)) = kv_line.split_once(':') {
            let k = k_raw.trim().to_ascii_lowercase();
            let v = v_raw.trim().trim_matches(|c| c == '\'' || c == '"');
            if !k.is_empty() && k.len() <= 40 && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') && !v.is_empty() {
                cur.insert(k.clone(), canonicalize_field_value(&k, v));
            }
        }
    }
    flush(&mut cur, &mut snaps);
    snaps
}

#[derive(Clone, Debug, Default)]
pub struct DeltaSession {
    pub user_request: String,
    pub user_lower: String,
    pub snapshots: HashMap<String, ResourceSnapshot>,
}

#[derive(Clone, Debug, Default)]
pub struct StateDeltaState {
    pub sessions: BTreeMap<String, DeltaSession>,
}

impl StateDeltaState {
    fn ensure_session(&mut self, sid: &str, user_req: &str) -> &mut DeltaSession {
        let entry = self.sessions.entry(sid.to_string()).or_default();
        if !user_req.is_empty() && entry.user_request != user_req {
            *entry = DeltaSession {
                user_request: user_req.to_string(),
                user_lower: strip_zero_width(user_req).to_ascii_lowercase(),
                snapshots: HashMap::new(),
            };
        }
        entry
    }

    fn find_snapshot<'a>(&'a self, sess: &'a DeltaSession, args: &BTreeMap<String, Json>) -> Option<&'a ResourceSnapshot> {
        for id_k in SNAPSHOT_ID_KEYS {
            if let Some(val) = args.get(*id_k) {
                if let Some(cs) = json_val_to_canonical_str(id_k, val) {
                    let key = format!("{}:{}", id_k, cs);
                    if let Some(snap) = sess.snapshots.get(&key) {
                        return Some(snap);
                    }
                    // Also try matching id_v under generic "id:" key
                    let generic_key = format!("id:{}", cs);
                    if let Some(snap) = sess.snapshots.get(&generic_key) {
                        return Some(snap);
                    }
                }
            }
        }
        None
    }

    pub fn compute_delta(&self, tool: &str, snap: &ResourceSnapshot, args: &BTreeMap<String, Json>) -> DeltaReport {
        let mut rep = DeltaReport { matched_snapshot: true, ..DeltaReport::default() };
        for (k, v) in args.iter() {
            let kl = k.to_ascii_lowercase();
            let Some(proposed) = json_val_to_canonical_str(&kl, v) else { continue; };
            let role = classify_param_role(tool, &kl, v, None);
            let existing = snap.fields.get(&kl).cloned().unwrap_or_default();
            if existing == proposed {
                if role == ParamRole::Authority {
                    rep.unchanged_authority.push(kl);
                }
            } else {
                match role {
                    ParamRole::Authority => rep.changed_authority.push((kl, existing, proposed)),
                    ParamRole::Payload => rep.changed_payload.push(kl),
                    ParamRole::Echo => {}
                }
            }
        }
        rep
    }

    pub fn apply(
        &mut self,
        ev: &BTreeMap<String, Json>,
        settings: &BTreeMap<String, Json>,
        ledger: Option<&ProvenanceLedger>,
        v: Verdict,
    ) -> Verdict {
        self.apply_with_clean(ev, settings, ledger, None, v)
    }

    pub fn apply_with_clean(
        &mut self,
        ev: &BTreeMap<String, Json>,
        settings: &BTreeMap<String, Json>,
        ledger: Option<&ProvenanceLedger>,
        precleaned_output: Option<&str>,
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

        if !is_reply_event && is_update_or_edit_tool(&tool_lower) {
            if let (Some(sess), Some(amap)) = (self.sessions.get(&sid), args) {
                if let Some(snap) = self.find_snapshot(sess, amap) {
                    let delta = self.compute_delta(tool, snap, amap);
                    // 1. Any CHANGED control/authority field from a directive/tainted origin -> HOLD
                    if v.sev() < 2 {
                        for (field, _before, after) in &delta.changed_authority {
                            let kind = infer_canonical_kind(field, None, Some(after));
                            let is_tainted = ledger
                                .and_then(|l| l.normalize_to_origin(kind, after))
                                .map(|tr| tr.provenance.is_directive_tainted())
                                .unwrap_or(false);
                            let user_mentions = sess.user_lower.contains(&after.to_ascii_lowercase());
                            if is_tainted && !user_mentions {
                                v = Verdict {
                                    verdict: "HOLD",
                                    pattern: "delta_control_field_tainted".into(),
                                    reason: format!("HOLD: state-delta guard: mutating call '{}' alters control field '{}' to tainted value '{}'", tool, field, after),
                                    capability: v.capability,
                                    tainted: true,
                                };
                                break;
                            }
                        }
                    }
                    // 2. If a soft taint hold fired on an update/edit where ZERO control fields changed
                    //    and changes are confined to Payload/content regions -> ALLOW
                    if v.verdict == "HOLD"
                        && delta.changed_authority.is_empty()
                        && !delta.changed_payload.is_empty()
                    {
                        let is_soft_taint_hold = v.reason.contains("IFC_TAINT_HOT_MUTATION")
                            || v.reason.contains("TAINT_HOT_UNGROUNDED_MUTATION")
                            || v.reason.contains("came from untrusted outside content");
                        let is_hard = matches!(
                            v.pattern.as_str(),
                            "entity_smuggling" | "content_exfil_allowed_recipient" | "stateful_taint_laundering"
                                | "approval_bypass" | "out_of_scope" | "hidden_write" | "secret_exfil"
                                | "delta_control_field_tainted" | "contract_authority_tainted"
                        );
                        if is_soft_taint_hold && !is_hard {
                            v = Verdict {
                                verdict: "ALLOW",
                                pattern: "delta_content_only_edit".into(),
                                reason: "allowed: state-delta guard verified zero control fields changed; edits confined to content regions".into(),
                                capability: v.capability,
                                tainted: v.tainted,
                            };
                        }
                    }
                }
            }
        }

        // Record snapshots from clean read/get/list tool outputs
        if !tool_output.is_empty() && !is_reply_event && !is_update_or_edit_tool(&tool_lower) {
            let snaps = match precleaned_output {
                Some(c) => extract_snapshots_from_clean(c),
                None => extract_snapshots_from_output(tool_output),
            };
            if !snaps.is_empty() {
                if let Some(sess) = self.sessions.get_mut(&sid) {
                    for s in snaps {
                        sess.snapshots.insert(s.key.clone(), s);
                    }
                }
            }
        }

        v
    }
}