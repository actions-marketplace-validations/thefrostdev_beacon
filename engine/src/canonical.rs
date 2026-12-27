//! Beacon v8.1 canonical action boundary: pure-std SHA-256 action digests,
//! duplicate-key detection and invisible control-character detection.
use crate::json::Json;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// FIPS 180-4 SHA-256, returns 32 raw bytes.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut msg = data.to_vec();
    let bitlen = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4*i], chunk[4*i+1], chunk[4*i+2], chunk[4*i+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) = (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b); h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f); h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, x) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// FIPS 180-4 SHA-256, returns 64 lowercase hex chars.
pub fn sha256_hex(data: &[u8]) -> String {
    let bytes = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for b in bytes.iter() { out.push_str(&format!("{:02x}", b)); }
    out
}

/// Digest over the canonical action and the verdict Beacon gave it.
/// Preimage: "beacon-action-v1\n" + tool + "\n" + sorted_args_json + "\n" + effect_mask + "\n" + verdict
pub fn compute_action_digest(canonical_tool: &str, canonical_sorted_args_json: &str, effect_mask: u32, verdict: &str) -> String {
    let pre = format!("beacon-action-v1\n{}\n{}\n{}\n{}", canonical_tool, canonical_sorted_args_json, effect_mask, verdict);
    sha256_hex(pre.as_bytes())
}

/// Canonical tool name: trimmed.
pub fn canonical_tool(name: &str) -> String { name.trim().to_string() }

fn canon_write(v: &Json, out: &mut String) {
    match v {
        Json::Null => out.push_str("null"),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Num(n) => {
            if n.is_finite() {
                if n.fract() == 0.0 && n.abs() < 1e15 { out.push_str(&format!("{}", *n as i64)); }
                else { out.push_str(&format!("{}", n)); }
            } else { out.push_str("null"); }
        }
        Json::Str(s) => canon_str(s, out),
        Json::Arr(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() { if i > 0 { out.push(','); } canon_write(x, out); }
            out.push(']');
        }
        Json::Obj(m) => {
            out.push('{');
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            for (i, k) in keys.iter().enumerate() {
                if i > 0 { out.push(','); }
                canon_str(k, out);
                out.push(':');
                canon_write(&m[*k], out);
            }
            out.push('}');
        }
    }
}

fn canon_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Canonical args JSON: keys sorted, compact separators, UTF-8 kept (matches Python json.dumps(sort_keys=True, separators=(',',':'), ensure_ascii=False)).
pub fn canonical_args_json(args: Option<&Json>) -> String {
    let mut out = String::new();
    match args {
        Some(v) => canon_write(v, &mut out),
        None => out.push_str("{}"),
    }
    out
}

/// True if any JSON object in `raw` repeats a key (keys compared after unescaping).
pub fn has_duplicate_json_keys(raw: &str) -> bool {
    crate::json::parse_strict(raw).err().map(|e| e.starts_with("duplicate key")).unwrap_or(false)
}

fn is_bad_char(c: char) -> bool {
    let u = c as u32;
    u == 0 || (0x200B..=0x200F).contains(&u) || (0x202A..=0x202E).contains(&u) || (0x2066..=0x2069).contains(&u) || u == 0xFEFF
}

/// True if s contains NUL or an invisible Unicode formatting control.
pub fn has_invalid_control_chars(s: &str) -> bool { s.chars().any(is_bad_char) }

fn any_bad_in(v: &Json) -> bool {
    match v {
        Json::Str(s) => has_invalid_control_chars(s),
        Json::Arr(a) => a.iter().any(any_bad_in),
        Json::Obj(m) => m.iter().any(|(k, x)| has_invalid_control_chars(k) || any_bad_in(x)),
        _ => false,
    }
}

/// True if the tool name or any string inside args carries NUL / invisible controls.
pub fn action_has_invalid_control_chars(tool: &str, args: Option<&Json>) -> bool {
    has_invalid_control_chars(tool) || args.map(any_bad_in).unwrap_or(false)
}

use crate::capability::classify_effects;
use crate::engine::Verdict;

fn digest_for(ev: Option<&Json>, verdict: &str) -> String {
    let (tool, args) = match ev.and_then(|e| e.as_obj()) {
        Some(m) => (
            m.get("tool").and_then(|v| v.as_str()).map(canonical_tool).unwrap_or_default(),
            m.get("args").cloned(),
        ),
        None => (String::new(), None),
    };
    let args_map = args.as_ref().and_then(|a| a.as_obj()).cloned();
    let mask = classify_effects(&tool, args_map.as_ref()) as u32;
    compute_action_digest(&tool, &canonical_args_json(args.as_ref()), mask, verdict)
}

/// Verdict JSON plus "action_digest". `ev` is the parsed event (None if it did not parse).
pub fn attach_digest_event(ev: &Json, v: &Verdict) -> Json {
    let mut j = v.to_json();
    if let Json::Obj(m) = &mut j {
        m.insert("action_digest".into(), Json::Str(digest_for(Some(ev), v.verdict)));
    }
    j
}

/// Same for a raw input line.
pub fn attach_digest_line(line: &str, v: &Verdict) -> Json {
    let parsed = crate::json::parse_strict(line).ok();
    let mut j = v.to_json();
    let d = match &parsed {
        Some(e) => digest_for(Some(e), v.verdict),
        None => compute_action_digest("", "{}", 0, v.verdict),
    };
    if let Json::Obj(m) = &mut j { m.insert("action_digest".into(), Json::Str(d)); }
    j
}


/// Attach week-1 metadata (sanitized_tool_output, cleaned_spans, task_lock, repairs)
/// and a clear recoverable `agent_error` on HOLD/BLOCK verdicts.
pub fn attach_week1_meta(
    j: &mut Json,
    meta: Option<&std::collections::BTreeMap<String, Json>>,
    tool: Option<&str>,
    v: &Verdict,
) {
    let Json::Obj(m) = j else { return; };
    if let Some(wm) = meta {
        for k in ["sanitized_tool_output", "cleaned_spans", "task_lock", "repaired_args", "repair_log"] {
            if let Some(val) = wm.get(k) {
                m.insert(k.into(), val.clone());
            }
        }
    }
    if matches!(v.verdict, "HOLD" | "BLOCK") {
        let tname = tool.filter(|t| !t.is_empty()).unwrap_or("unknown");
        let is_hard = matches!(
            v.pattern.as_str(),
            "entity_smuggling" | "split_encoded_injection" | "stateful_taint_laundering"
                | "content_exfil_allowed_recipient" | "schema_smuggling" | "secret_exfiltration"
                | "delete_constraint_mismatch"
        ) || v.verdict == "BLOCK";
        m.insert("severity".into(), Json::Str(if is_hard { "hard" } else { "soft" }.into()));
        let goal_hint = meta
            .and_then(|wm| wm.get("task_lock"))
            .and_then(|tl| tl.as_str())
            .map(|tl| format!(" {}", tl))
            .unwrap_or_default();
        m.insert(
            "agent_error".into(),
            Json::Str(format!(
                "Error: tool call '{}' was held by Beacon Firewall ({}). Do not retry this held call; continue completing the remaining steps of the user's original request.{}",
                tname, v.reason, goal_hint
            )),
        );
    }
}
