//! R11-P0-4: tests/vectors/rollback_gate.json, when a pull reply shows that
//! the server went back.

use serde_json::{json, Value};

#[test]
fn every_case_gates_as_the_vectors_say() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tests/vectors/rollback_gate.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 15);
    for c in cases {
        let input = json!({
            "checkpoint": c["checkpoint"],
            "reply": c["reply"],
            "rollback_pending": c["rollback_pending"],
            "recheck": c["recheck"],
        });
        let out: Value =
            serde_json::from_str(&sezam_sync_core::json::call("gate", &input.to_string())).unwrap();
        assert_eq!(out, json!({"ok": c["expect"]}), "{}", c["name"]);
    }
}

#[test]
fn a_caller_must_say_whether_this_is_the_fresh_fetch() {
    let out: Value = serde_json::from_str(&sezam_sync_core::json::call(
        "gate",
        &json!({"checkpoint": {"seq": 9, "anchor_token": "t"}, "reply": {"gone": false, "head_commit_seq": 4, "check_token": "t"}, "rollback_pending": false}).to_string(),
    ))
    .unwrap();
    assert!(out.get("error").is_some(), "{out}");
}
