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

/// R12-INV2 (capability runs 895, 907, 1001): a revoked author's records come
/// back only from the admin the held log names (the users row only without a
/// log), or from the admin by the rows when the restored log ends where every
/// row of its members is.
#[test]
fn every_revoked_author_is_refused_as_the_server_refused_it() {
    let v = vectors();
    let cases = v["revoked_author"].as_array().unwrap();
    assert!(cases.len() >= 2160);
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
            call("server_revoked_author_refusal", input),
            expect,
            "{}",
            c["name"]
        );
    }
}

/// The core's error for `input`, none when it answered.
fn refusal(op: &str, input: Value) -> Option<String> {
    let out: Value =
        serde_json::from_str(&sezam_sync_core::json::call(op, &input.to_string())).unwrap();
    out.get("error").map(|e| e.to_string())
}

/// Review 12 of d70aba5: a left-out input read as "nothing against it".
#[test]
fn a_left_out_input_is_no_answer() {
    let v = vectors();
    let refused = v["restored_keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| !c["account"].is_null() && c["expect"] == "keys")
        .unwrap();
    let (input, _) = split(refused);
    for left_out in ["account", "before"] {
        let mut partial = input.clone();
        partial.remove(left_out);
        let got = refusal("server_restored_keys_refusal", Value::Object(partial));
        assert!(
            got.is_some_and(|e| e.contains(&format!("missing field `{left_out}`"))),
            "{left_out}"
        );
    }
    let m = "01JF00000000000000000000MM";
    let tree = |nodes: Value, ever: Value| serde_json::json!({"node_id": "n000", "nodes": nodes, "ever_admin": ever});
    let two = serde_json::json!({"n000": [m, "n001"], "n001": [m, null]});
    assert_eq!(
        refusal(
            "server_tree_owner",
            tree(two.clone(), serde_json::json!({m: false}))
        ),
        None
    );
    assert!(
        refusal("server_tree_owner", tree(two, serde_json::json!({})))
            .is_some_and(|e| e.contains("not asked"))
    );
    let unread = serde_json::json!({"n000": [m, "n001"]});
    assert!(refusal(
        "server_tree_owner",
        tree(unread, serde_json::json!({m: false}))
    )
    .is_some_and(|e| e.contains("folder n001 not read")));
}

/// Review 12 P2-6: sync.py _is_below and _require_vouched.
#[test]
fn every_move_and_rotation_is_judged_as_the_server_judged_it() {
    let v = vectors();
    for (op, section, at_least) in [
        ("server_is_below", "is_below", 20),
        ("server_rotation_unvouched", "unvouched", 200),
    ] {
        let cases = v[section].as_array().unwrap();
        assert!(cases.len() >= at_least, "{section}");
        for c in cases {
            let (input, expect) = split(c);
            assert_eq!(call(op, input), expect, "{}", c["name"]);
        }
    }
    let unread = serde_json::json!({"node_id": "f000", "ancestor_id": "f009", "nodes": {"f000": ["o", "f001"]}});
    assert!(refusal("server_is_below", unread).is_some_and(|e| e.contains("folder f001 not read")));
    let mut no_flag = split(&v["unvouched"][0]).0;
    no_flag["objects"] = serde_json::json!([{"id": "01JF0000000000000000000000", "object_type": "entry",
        "version": 1, "payload_hash": "00".repeat(32)}]);
    assert!(refusal("server_rotation_unvouched", Value::Object(no_flag))
        .is_some_and(|e| e.contains("signed is required")));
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
