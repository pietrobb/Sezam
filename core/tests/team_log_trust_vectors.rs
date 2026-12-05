//! The shared team log trust vectors (tests/vectors/team_log_trust.json,
//! written by tests/team_log_trust_vectors.py) through the core's one entry
//! point: the founder's key lineage and whether a device trusts the log
//! (review 11 R11-P2-1a).

use std::path::PathBuf;

use serde_json::{json, Value};

fn vectors() -> Value {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/vectors/team_log_trust.json");
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn call(op: &str, input: Value) -> Value {
    let out: Value =
        serde_json::from_str(&sezam_sync_core::json::call(op, &input.to_string())).unwrap();
    assert!(out.get("error").is_none(), "{op}: {out}");
    out["ok"].clone()
}

#[test]
fn every_lineage_is_the_reference_lineage() {
    let v = vectors();
    let cases = v["lineage"].as_array().unwrap();
    assert!(cases.len() >= 8);
    for c in cases {
        let got = call("team_log_founder_lineage", json!({"bodies": c["bodies"]}));
        assert_eq!(got, c["expect"], "{}", c["name"]);
    }
}

#[test]
fn every_retired_key_is_vouched_for_by_the_reference_posters() {
    let v = vectors();
    let cases = v["posters"].as_array().unwrap();
    assert!(cases.len() >= 50);
    for c in cases {
        let mut input = c.as_object().unwrap().clone();
        input.remove("name");
        let expect = input.remove("expect").unwrap();
        let got = call("key_voucher_posters", Value::Object(input));
        assert_eq!(got, expect, "{}", c["name"]);
    }
}

#[test]
fn every_device_trusts_what_the_reference_trusts() {
    let v = vectors();
    let cases = v["trusted"].as_array().unwrap();
    assert!(cases.iter().any(|c| c["expect"] == json!(true)));
    assert!(cases.iter().any(|c| c["expect"] == json!(false)));
    for c in cases {
        let mut input = c.as_object().unwrap().clone();
        input.remove("name");
        let expect = input.remove("expect").unwrap();
        let got = call("team_log_trusted", Value::Object(input));
        assert_eq!(got, expect, "{}", c["name"]);
    }
}
