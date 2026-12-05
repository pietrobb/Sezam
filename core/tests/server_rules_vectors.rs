//! The shared server rule vectors (tests/vectors/server_rules.json, written
//! by tests/server_rule_vectors.py) through the core's one entry point: the
//! restored-keys refusal, the restore uploader's team admin and the personal
//! tree's owner (review 11 R11-P2-1c).

use std::path::PathBuf;

use serde_json::{Map, Value};

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/vectors/server_rules.json");
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn call(op: &str, input: Map<String, Value>) -> Value {
    let out: Value = serde_json::from_str(&sezam_sync_core::json::call(
        op,
        &Value::Object(input).to_string(),
    ))
    .unwrap();
    assert!(out.get("error").is_none(), "{op}: {out}");
    out["ok"].clone()
}

/// The case without its name and answer, and the answer.
fn split(case: &Value) -> (Map<String, Value>, Value) {
    let mut input = case.as_object().unwrap().clone();
    input.remove("name");
    let expect = input.remove("expect").unwrap();
    (input, expect)
}

#[test]
fn every_restored_key_is_refused_as_the_server_refused_it() {
    let v = vectors();
    let cases = v["restored_keys"].as_array().unwrap();
    assert!(cases.len() >= 500);
    for c in cases {
        let (input, expect) = split(c);
        assert_eq!(
            call("server_restored_keys_refusal", input),
            expect,
            "{}",
            c["name"]
        );
    }
}

#[test]
fn every_restore_uploader_is_the_admin_the_server_named() {
    let v = vectors();
    let cases = v["uploader_admin"].as_array().unwrap();
    assert!(cases.len() >= 400);
    for c in cases {
        let (mut input, expect) = split(c);
        for side in ["before", "current"] {
            let team = match &input[side] {
                Value::String(name) => v["teams"][name.as_str()].clone(),
                other => other.clone(),
            };
            input.insert(side.to_string(), team);
        }
        assert_eq!(
            call("server_uploader_team_admin", input),
            expect,
            "{}",
            c["name"]
        );
    }
}

#[test]
fn every_personal_tree_has_the_owner_the_server_found() {
    let v = vectors();
    let cases = v["tree_owner"].as_array().unwrap();
    assert!(cases.len() >= 50);
    for c in cases {
        let (input, expect) = split(c);
        assert_eq!(call("server_tree_owner", input), expect, "{}", c["name"]);
    }
}
