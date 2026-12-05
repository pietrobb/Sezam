//! R11-P0-1: tests/vectors/lost_by_server.json, what a client saves to a
//! file before it takes a restored server's state.

use serde_json::{json, Value};

#[test]
fn every_case_saves_what_the_vectors_say() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tests/vectors/lost_by_server.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 11);
    for c in cases {
        let input = json!({"held": c["held"], "served": c["served"]});
        let out: Value = serde_json::from_str(&sezam_sync_core::json::call(
            "lost_by_server",
            &input.to_string(),
        ))
        .unwrap();
        assert_eq!(out, json!({"ok": c["expect"]}), "{}", c["name"]);
    }
}
