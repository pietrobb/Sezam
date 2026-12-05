//! R12-N1: tests/vectors/not_served.json, what a list from 0 left out that a
//! client keeps and names.

use serde_json::{json, Value};

#[test]
fn every_case_names_what_the_vectors_say() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tests/vectors/not_served.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for c in cases {
        let input = json!({"held": c["held"], "served": c["served"]});
        let out: Value = serde_json::from_str(&sezam_sync_core::json::call(
            "not_served",
            &input.to_string(),
        ))
        .unwrap();
        assert_eq!(out, json!({"ok": c["expect"]}), "{}", c["name"]);
    }
}
