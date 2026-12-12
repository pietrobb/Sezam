//! Review 13 (06c2adf) recommendation 7: the depth limit holds for the whole
//! subtree a folder move takes along. Capability run 1100: the verdict is the
//! same whatever the context, the batch alone (a desktop's delta pull) or the
//! whole state (a pull from 0, the page, the phone): each folder by what is
//! above it. A desktop whose batch moves a held subtree past the limit then
//! audits from 0 (sync_writers.py), so it cuts what a pull from 0 cuts.

use serde_json::{json, Value};

const ME: &str = "UUUUUUUUUUUUUUUUUUUUUUUUUU";

fn node(id: &str, parent: Option<&str>) -> Value {
    json!({"id": id, "object_type": "node", "parent_ref": parent, "signer": ME})
}

fn writes(objects: Vec<Value>, context: Value) -> Value {
    let input = json!({"objects": objects, "own_user_id": ME, "context": context});
    let out: Value = serde_json::from_str(&sezam_sync_core::json::call(
        "authority_unauthorized_writes",
        &input.to_string(),
    ))
    .unwrap();
    assert!(out.get("error").is_none(), "{out}");
    out["ok"].clone()
}

/// A00 (top) .. A59: A59 has 59 folders above it.
fn chain() -> Vec<Value> {
    (0..60)
        .map(|k| {
            let parent = (k > 0).then(|| format!("A{:02}", k - 1));
            node(&format!("A{k:02}"), parent.as_deref())
        })
        .collect()
}

/// F0 below A59, F1..F9 each below the one before.
fn moved_subtree() -> Vec<Value> {
    let mut out = vec![node("F0", Some("A59"))];
    out.extend((1..10).map(|k| node(&format!("F{k}"), Some(&format!("F{}", k - 1)))));
    out
}

#[test]
fn the_moved_folder_alone_lands() {
    // A desktop's delta pull: the batch has the move only, the chain is held.
    let out = writes(
        vec![node("F0", Some("A59"))],
        json!({"known_nodes": chain()}),
    );
    assert_eq!(out["blocked"], json!([]));
}

#[test]
fn the_whole_state_cuts_the_subtree_at_the_limit_and_keeps_the_move() {
    // A pull from 0: F0 has 60 folders above it, F4 the 64th.
    let mut objects = chain();
    objects.extend(moved_subtree());
    let out = writes(objects, json!({}));
    let blocked: Vec<String> = serde_json::from_value(out["blocked"].clone()).unwrap();
    assert_eq!(blocked, ["F4", "F5", "F6", "F7", "F8", "F9"]);
    assert_eq!(
        out["refusals"]["F4"],
        json!("more than 64 folders above it, or a cycle")
    );
}

#[test]
fn a_held_tree_and_the_whole_state_decide_the_moved_folder_alike() {
    let alone = writes(
        vec![node("F0", Some("A59"))],
        json!({"known_nodes": chain()}),
    );
    let mut objects = chain();
    objects.extend(moved_subtree());
    let whole = writes(objects, json!({}));
    let blocked = |out: &Value| out["blocked"].as_array().unwrap().contains(&json!("F0"));
    assert_eq!(blocked(&alone), blocked(&whole));
}
