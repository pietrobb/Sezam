//! R1 (plan WP2, review C5/C7): tests/vectors/key_store.json, the use of a
//! key a device kept in its append-only store (core/src/key_store.rs).

use std::path::PathBuf;

use serde_json::Value;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/vectors/key_store.json");
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn call(input: &Value) -> Value {
    serde_json::from_str(&sezam_sync_core::json::call(
        "held_key_use",
        &input.to_string(),
    ))
    .unwrap()
}

#[test]
fn held_key_use_as_the_vectors_decide() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 15);
    for case in cases {
        let input = serde_json::json!({"entry": case["entry"], "named": case["named"], "user": case["user"]});
        assert_eq!(call(&input)["ok"], case["expect"], "{}", case["name"]);
    }
}

#[test]
fn held_key_use_refuses_what_it_cannot_read() {
    let v = vectors();
    for case in v["refused"].as_array().unwrap() {
        let input = serde_json::json!({"entry": case["entry"], "named": case["named"], "user": case["user"]});
        assert!(call(&input).get("error").is_some(), "{}", case["name"]);
    }
}
