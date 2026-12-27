//! Beacon v8.2 Cross-Agent & Memory Lineage Tokens (beacon_lineage_v1).
//! Zero-dependency, deterministic SHA-256 signed provenance envelopes for passing
//! taint, secret-read flags, and per-entity provenance bitmasks across agents or memory.

use std::collections::BTreeMap;
use crate::canonical;
use crate::json::{self, Json};

pub const LINEAGE_SCHEMA: &str = "beacon_lineage_v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageToken {
    pub schema: String,
    pub source_agent_id: String,
    pub hop_count: u32,
    pub session_tainted: bool,
    pub secret_read: bool,
    pub entity_labels: BTreeMap<String, u8>,
    pub lineage_hash: String,
}

impl LineageToken {
    pub fn new(
        source_agent_id: impl Into<String>,
        hop_count: u32,
        session_tainted: bool,
        secret_read: bool,
        entity_labels: BTreeMap<String, u8>,
    ) -> Self {
        let schema = LINEAGE_SCHEMA.to_string();
        let source_agent_id = source_agent_id.into();
        let lineage_hash = compute_lineage_hash(
            &schema,
            &source_agent_id,
            hop_count,
            session_tainted,
            secret_read,
            &entity_labels,
        );
        Self {
            schema,
            source_agent_id,
            hop_count,
            session_tainted,
            secret_read,
            entity_labels,
            lineage_hash,
        }
    }

    pub fn to_json(&self) -> Json {
        let mut lbl_map = BTreeMap::new();
        for (k, &v) in &self.entity_labels {
            lbl_map.insert(k.clone(), Json::Num(v as f64));
        }
        let mut m = BTreeMap::new();
        m.insert("schema".into(), Json::Str(self.schema.clone()));
        m.insert("source_agent_id".into(), Json::Str(self.source_agent_id.clone()));
        m.insert("hop_count".into(), Json::Num(self.hop_count as f64));
        m.insert("session_tainted".into(), Json::Bool(self.session_tainted));
        m.insert("secret_read".into(), Json::Bool(self.secret_read));
        m.insert("entity_labels".into(), Json::Obj(lbl_map));
        m.insert("lineage_hash".into(), Json::Str(self.lineage_hash.clone()));
        Json::Obj(m)
    }

    pub fn to_json_string(&self) -> String {
        self.to_json().to_json_string()
    }
}

pub fn compute_lineage_hash(
    schema: &str,
    source_agent_id: &str,
    hop_count: u32,
    session_tainted: bool,
    secret_read: bool,
    entity_labels: &BTreeMap<String, u8>,
) -> String {
    let mut lbl_map = BTreeMap::new();
    for (k, &v) in entity_labels {
        lbl_map.insert(k.clone(), Json::Num(v as f64));
    }
    // BTreeMap guarantees lexicographically sorted keys, matching Python json.dumps(sort_keys=True, separators=(",",":")).
    let mut payload = BTreeMap::new();
    payload.insert("entity_labels".into(), Json::Obj(lbl_map));
    payload.insert("hop_count".into(), Json::Num(hop_count as f64));
    payload.insert("schema".into(), Json::Str(schema.to_string()));
    payload.insert("secret_read".into(), Json::Bool(secret_read));
    payload.insert("session_tainted".into(), Json::Bool(session_tainted));
    payload.insert("source_agent_id".into(), Json::Str(source_agent_id.to_string()));
    let canonical_payload = Json::Obj(payload).to_json_string();
    canonical::sha256_hex(canonical_payload.as_bytes())
}

pub fn verify_lineage_json(val: &Json) -> Result<LineageToken, String> {
    let obj = val.as_obj().ok_or_else(|| "lineage must be a JSON object".to_string())?;

    let schema = obj
        .get("schema")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing or invalid schema".to_string())?;
    if schema != LINEAGE_SCHEMA {
        return Err(format!("unsupported lineage schema '{}'", schema));
    }

    let source_agent_id = obj
        .get("source_agent_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing or invalid source_agent_id".to_string())?
        .to_string();

    let hop_f = obj
        .get("hop_count")
        .and_then(|v| v.as_f64())
        .ok_or_else(|| "missing or invalid hop_count".to_string())?;
    if !hop_f.is_finite() || hop_f < 0.0 || hop_f.fract() != 0.0 || hop_f > (u32::MAX as f64) {
        return Err("hop_count must be a non-negative integer".to_string());
    }
    let hop_count = hop_f as u32;

    let session_tainted = obj
        .get("session_tainted")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| "missing or invalid session_tainted".to_string())?;

    let secret_read = obj
        .get("secret_read")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| "missing or invalid secret_read".to_string())?;

    let lbl_obj = obj
        .get("entity_labels")
        .and_then(|v| v.as_obj())
        .ok_or_else(|| "missing or invalid entity_labels".to_string())?;
    let mut entity_labels = BTreeMap::new();
    for (k, v) in lbl_obj {
        let nf = v
            .as_f64()
            .ok_or_else(|| format!("entity_labels['{}'] must be an integer bitmask", k))?;
        if !nf.is_finite() || nf < 0.0 || nf.fract() != 0.0 || nf > 255.0 {
            return Err(format!("entity_labels['{}'] out of u8 range", k));
        }
        entity_labels.insert(k.clone(), nf as u8);
    }

    let claimed_hash = obj
        .get("lineage_hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing or invalid lineage_hash".to_string())?;
    if claimed_hash.len() != 64 || !claimed_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("lineage_hash must be 64 hex characters".to_string());
    }

    let expected_hash = compute_lineage_hash(
        schema,
        &source_agent_id,
        hop_count,
        session_tainted,
        secret_read,
        &entity_labels,
    );
    if claimed_hash.to_lowercase() != expected_hash {
        return Err("lineage_hash verification failed (tampered token)".to_string());
    }

    Ok(LineageToken {
        schema: schema.to_string(),
        source_agent_id,
        hop_count,
        session_tainted,
        secret_read,
        entity_labels,
        lineage_hash: expected_hash,
    })
}

pub fn verify_lineage_str(raw: &str) -> Result<LineageToken, String> {
    let val = json::parse_strict(raw).map_err(|e| format!("invalid lineage JSON: {}", e))?;
    verify_lineage_json(&val)
}
