//! R11-P1-4: tests/vectors/signer_outcomes.json through the JSON interface
//! every client calls (signer_outcomes).

use serde_json::{json, Value};

#[test]
fn every_case_has_its_outcome() {
    let path = format!(
        "{}/../tests/vectors/signer_outcomes.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() > 32);
    for case in cases {
        let input = json!({"items": case["items"]}).to_string();
        let out: Value =
            serde_json::from_str(&sezam_sync_core::json::call("signer_outcomes", &input)).unwrap();
        assert_eq!(out["ok"]["outcomes"], case["outcomes"], "{case}");
        assert_eq!(out["ok"]["team_refused"], case["team_refused"], "{case}");
    }
}

#[test]
fn a_field_left_out_is_refused() {
    let out = sezam_sync_core::json::call("signer_outcomes", r#"{"items": [{"verified": true}]}"#);
    assert!(out.contains("\"error\""), "{out}");
}
