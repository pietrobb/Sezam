//! Package 3.2: tests/vectors/decide_pulled.json, what a pulled copy does to
//! an unsent change.

use serde_json::{json, Value};

#[test]
fn every_case_ends_as_the_table_says() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tests/vectors/decide_pulled.json"
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 40);
    for c in cases {
        let input = json!({"unsent": c["unsent"], "pulled": c["pulled"]});
        let out: Value = serde_json::from_str(&sezam_sync_core::json::call(
            "decide_pulled",
            &input.to_string(),
        ))
        .unwrap();
        assert_eq!(out, json!({"ok": c["expect"]}), "{}", c["name"]);
    }
}
