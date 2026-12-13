//! The wire protocol between control plane and sensors (docs/protocol.md). Python side: src/beat/wire.py.
//!
//! A NATS message's **payload is a content-addressed blob**, byte for byte: a question or an answer. Its **headers are
//! the relations**: which survey, which target, when. The receiver hashes the payload it got (sha256 of the bytes), so
//! the two sides never have to agree on a canonical form; the writer of a blob writes canonical JSON (sorted keys, no
//! whitespace) once so that equal content gets equal bytes.
//!
//!   beat.ask.all, beat.ask.host.<name>   core NATS   payload: question   Beat-Survey, Beat-Question, Beat-Key,
//!                                                                         Beat-Timeout, Beat-Issued, Beat-Deadline,
//!                                                                         Beat-Targets (optional: only these answer),
//!                                                                         Beat-Subjects (optional: what it is about)
//!   beat.answer.<survey>                 request     payload: sealed     Beat-Survey, Beat-Question, Beat-Target,
//!                                                    answer              Beat-Outcome, Beat-Started, Beat-Finished,
//!                                                                         Beat-Sensor; reply {"stored": true} or
//!                                                                         {"refused": why}, once it is stored
//!   beat.ack.<survey>                    core NATS   no payload          Beat-Survey, Beat-Question, Beat-Target,
//!                                                                         Beat-Answer-By, Beat-Sensor (only when the
//!                                                                         answer is not out within a second)
//!   beat.heartbeat.<name>                core NATS   payload: entry      {name, sensor, labels, started, guide, sandbox, secret_walk, at, collectors, signature}; signed (kind heartbeat, over the entry without its signature); every collector keeps the fresh (<35 s) ones in memory
//!   beat.guide.put                       request     payload: guide      the builtins guide beat-probe prints; reply {"hash"} (kept by its hash)
//!   beat.deny.get                        request     no payload          reply: the org root's deny list as signed, or empty
//!   beat.order.get.<name>                request     {"held": version}   reply: the host's standing order when newer than that,
//!                                                                         Beat-Cred, Beat-Key, Beat-Targets, signed and
//!                                                                         countersigned (kind order); else empty
//!   beat.hits.<name>                     request     payload: sealed     Beat-Order (its version), Beat-Batch, Beat-Target,
//!                                                    hits                Beat-Sensor; signed (kind hits); reply as an answer's
//!
//! Questions, acks and answers carry Beat-Signature (seal.rs): questions the collector's, acks and answers ours. No
//! JetStream, nothing kept on the bus (0.3): the collector that asked a survey listens on its subjects while it holds
//! the survey's key, and the sensor sends an answer again until that collector says it is stored, or the deadline.

use serde_json::{json, Value};

pub const ASK_ALL: &str = "beat.ask.all";
pub const GUIDE_PUT: &str = "beat.guide.put";
/// The org root's deny list (docs/security.md H16), as the collector holds it.
pub const DENY_GET: &str = "beat.deny.get";

pub fn order_get(name: &str) -> String {
    format!("beat.order.get.{name}")
}

pub fn hits_subject(name: &str) -> String {
    format!("beat.hits.{name}")
}

pub fn ask_host(name: &str) -> String {
    format!("beat.ask.host.{name}")
}

pub fn answer_subject(survey: &str) -> String {
    format!("beat.answer.{survey}")
}

pub fn ack_subject(survey: &str) -> String {
    format!("beat.ack.{survey}")
}

pub fn heartbeat_subject(name: &str) -> String {
    format!("beat.heartbeat.{name}")
}

/// A name that can be one token of a subject: not empty, no `.`, space or wildcard.
pub fn is_token(s: &str) -> bool {
    !s.is_empty() && !s.contains(['.', ' ', '*', '>'])
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Canonical JSON: serde_json's default map is ordered by key, and `to_vec` writes no whitespace.
pub fn canonical(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).expect("a JSON value serializes")
}

/// A question as the sensor reads it: `{v: 1, name, source, libraries: {}, params: {}}`.
pub struct Question {
    pub name: String,
    pub source: String,
    /// The question's arguments (an object, inside its hash), as canonical JSON for beat-probe's --params; None
    /// when it has none.
    pub params: Option<String>,
}

/// More than this as JSON and a question's params are refused (one argument to beat-probe, as Beat-Subjects).
pub const MAX_PARAMS_BYTES: usize = 64 * 1024;

pub fn parse_question(payload: &[u8]) -> Result<Question, String> {
    let v: Value = serde_json::from_slice(payload).map_err(|e| format!("question is not JSON: {e}"))?;
    if v["v"] != json!(1) {
        return Err(format!("unsupported question version {}", v["v"]));
    }
    let source = v["source"].as_str().ok_or("question has no source")?.to_string();
    let name = v["name"].as_str().unwrap_or("question.star").to_string();
    // Libraries (load(), docs/probes.md D5) are part of the question's hash already; beat-probe does not take them
    // yet, so a question that has them is refused rather than answered without them.
    if v["libraries"].as_object().is_some_and(|m| !m.is_empty()) {
        return Err("question libraries are not supported by this sensor yet".into());
    }
    let params = match &v["params"] {
        Value::Null => None,
        Value::Object(m) if m.is_empty() => None,
        p @ Value::Object(_) => {
            let text = String::from_utf8(canonical(p)).expect("JSON is UTF-8");
            if text.len() > MAX_PARAMS_BYTES {
                return Err(format!("question params are {} bytes as JSON, more than {MAX_PARAMS_BYTES}", text.len()));
            }
            Some(text)
        }
        _ => return Err("question params must be an object".into()),
    };
    Ok(Question { name, source, params })
}

/// The answer blob: what the sensor said, nothing about who or when (C17). From beat-probe's run result
/// (docs/probes.md §9), `probe`, `name`, `started`, `finished` and `usage` move to the headers or are dropped.
/// `secrets` (gate 1's masks and flags, docs/security.md) is kept when beat-probe found something, and absent
/// otherwise, so a clean answer keeps its hash.
pub fn answer_from_result(result: &Value) -> Value {
    let mut a = json!({
        "v": 1,
        "outcome": result["outcome"],
        "records": result["records"],
        "failures": result["failures"],
        "error": result["error"],
        "diag": result["diag"],
        "notes": result["notes"],
    });
    if let Some(s) = result.get("secrets").filter(|s| !s.is_null()) {
        a["secrets"] = s.clone();
    }
    a
}

/// An answer for a question the sensor could not run at all (bad question, beat-probe crashed, time limit).
pub fn answer_error(kind: &str, message: &str) -> Value {
    json!({
        "v": 1, "outcome": "error", "records": [], "failures": [],
        "error": {"kind": kind, "message": message, "span": ""}, "diag": "", "notes": [],
    })
}

/// Room left for the headers when an answer is checked against the server's message limit.
pub const HEADROOM: usize = 8 * 1024;

/// The answer that replaces one too large to publish (over the server's max_payload): without it the sensor would be
/// silent. It says how large the answer was and where the bytes are (records by subject type, the part before ':'),
/// so the probe's author knows what to aggregate. The same text as src/beat/wire.py `too_large`.
pub fn answer_too_large(answer: &Value, size: usize, limit: usize) -> Value {
    let records = answer["records"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let mut by_type: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
    for r in records {
        let subject = r["subject"].as_str().unwrap_or("");
        let t = subject.split(':').next().unwrap_or("").to_string();
        let e = by_type.entry(t).or_default();
        e.0 += 1;
        e.1 += canonical(r).len() + 1;
    }
    let mut top: Vec<_> = by_type.into_iter().collect();
    top.sort_by(|a, b| b.1 .1.cmp(&a.1 .1).then(a.0.cmp(&b.0)));
    let parts: Vec<String> = top.iter().take(3)
        .map(|(t, (n, b))| format!("{t}: {n} records, {} KB", b / 1024)).collect();
    let message = format!(
        "answer too large: {size} bytes, {} records, over the {limit}-byte message limit; most bytes by subject type: {}; \
         aggregate in the probe (counts, quantiles, summaries) or emit fewer records",
        records.len(), parts.join("; "));
    let mut a = answer_error("too_large", &message);
    a["notes"] = answer["notes"].clone();
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same vectors are checked by tests/test_wire.py, so both sides write the same bytes for the same content.
    #[test]
    fn canonical_vectors() {
        let text = std::fs::read_to_string(crate::test_vectors("wire_vectors.json")).unwrap();
        let vectors: Value = serde_json::from_str(&text).unwrap();
        for case in vectors.as_array().unwrap() {
            let bytes = canonical(&case["value"]);
            assert_eq!(String::from_utf8(bytes.clone()).unwrap(), case["canonical"].as_str().unwrap());
            assert_eq!(sha256_hex(&bytes), case["sha256"].as_str().unwrap());
        }
    }

    #[test]
    fn question_params_are_an_object() {
        let q = br#"{"v":1,"name":"a.star","source":"def main(): pass","libraries":{},"params":{"x":1,"log":"/var/log/a"}}"#;
        assert_eq!(parse_question(q).unwrap().params.as_deref(), Some(r#"{"log":"/var/log/a","x":1}"#));
        let q = br#"{"v":1,"name":"a.star","source":"def main(): pass","libraries":{},"params":{}}"#;
        assert_eq!(parse_question(q).unwrap().params, None);
        let q = br#"{"v":1,"name":"a.star","source":"def main(): pass","libraries":{},"params":[1]}"#;
        assert!(parse_question(q).is_err());
        let q = br#"{"v":1,"name":"a.star","source":"def main(): pass","libraries":{"l.star":"x"},"params":{}}"#;
        assert!(parse_question(q).is_err());
    }

    #[test]
    fn answer_has_no_time() {
        let r = json!({"probe": "x", "name": "a", "started": "t0", "finished": "t1", "outcome": "ok", "records": [],
                       "failures": [], "error": null, "diag": "", "notes": [], "usage": {"wall_ms": 3}});
        let a = String::from_utf8(canonical(&answer_from_result(&r))).unwrap();
        assert!(!a.contains("t0") && !a.contains("wall_ms"));
    }

    #[test]
    fn secrets_section_is_kept_only_when_present() {
        let mut r = json!({"outcome": "ok", "records": [], "failures": [], "error": null, "diag": "", "notes": []});
        assert!(answer_from_result(&r).get("secrets").is_none());
        r["secrets"] = json!({"check": true, "masked": [{"at": "records[0].value", "rule": "github-pat"}], "flagged": []});
        assert_eq!(answer_from_result(&r)["secrets"]["masked"][0]["rule"], "github-pat");
    }

    #[test]
    fn too_large_says_where_the_bytes_are() {
        let recs: Vec<Value> = (0..50).map(|i| json!({"subject": format!("job:{i}"), "key": "state", "value": "FAILED"}))
            .chain([json!({"subject": "host", "key": "os", "value": "x"})]).collect();
        let a = json!({"v": 1, "outcome": "ok", "records": recs, "failures": [], "error": null, "diag": "", "notes": ["n"]});
        let t = answer_too_large(&a, 2_000_000, 1_048_576);
        assert_eq!(t["outcome"], "error");
        assert_eq!(t["error"]["kind"], "too_large");
        let m = t["error"]["message"].as_str().unwrap();
        assert!(m.starts_with("answer too large: 2000000 bytes, 51 records, over the 1048576-byte"), "{m}");
        assert!(m.contains("job: 50 records") && m.find("job:") < m.find("host:"), "{m}");
        assert_eq!(t["records"], json!([]));
        assert_eq!(t["notes"], json!(["n"]));
    }
}
