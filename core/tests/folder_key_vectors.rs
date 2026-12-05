//! The shared folder key vectors (tests/vectors/folder_key.json, written by
//! tests/folder_key_vectors.py) through the core's one entry point: a
//! folder's key authors and the key a new item in it is sealed under
//! (review 11 R11-P2-1d).

use std::path::PathBuf;

use serde_json::{Map, Value};

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/vectors/folder_key.json");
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

/// The case without its name, the server's labels and answer, and the answer.
fn split(case: &Value) -> (Map<String, Value>, Value) {
    let mut input = case.as_object().unwrap().clone();
    input.remove("name");
    input.remove("labels");
    let expect = input.remove("expect").unwrap();
    (input, expect)
}

#[test]
fn every_folder_gets_the_key_the_signed_facts_name() {
    let v = vectors();
    let cases = v["folder_key"].as_array().unwrap();
    assert!(cases.len() >= 250);
    for c in cases {
        let (input, expect) = split(c);
        assert_eq!(call("folder_key", input), expect, "{}", c["name"]);
    }
}

#[test]
fn every_folder_has_the_key_authors_of_its_tree() {
    let v = vectors();
    let cases = v["key_authors"].as_array().unwrap();
    assert!(cases.len() >= 250);
    for c in cases {
        let (input, expect) = split(c);
        assert_eq!(call("folder_key_authors", input), expect, "{}", c["name"]);
    }
}

#[test]
fn a_key_dated_in_the_future_is_not_a_folder_s_key_and_a_bad_id_is_no_date() {
    use sezam_sync_core::folder_key::ulid_time_ms;
    assert_eq!(ulid_time_ms("0000000001"), Some(1));
    assert_eq!(ulid_time_ms("000000000z"), Some(31));
    assert_eq!(ulid_time_ms("000000000U"), None);
    assert_eq!(ulid_time_ms("short"), None);
}
