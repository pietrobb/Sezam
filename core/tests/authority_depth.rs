//! Review 13 (06c2adf) recommendation 7: the depth limit holds for the whole
//! subtree a folder move takes along. The desktop judges a pull's batch with
//! its held folders as context; judged alone, a moved folder passed and the
//! device kept a subtree past the limit that a device pulling from 0 cuts off.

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

#[test]
fn a_move_whose_held_subtree_ends_past_the_limit_is_refused() {
    // F0 below A59: 60 folders above it; 9 levels below it end at 69.
    let out = writes(
        vec![node("F0", Some("A59"))],
        json!({"known_nodes": chain(), "levels_below": {"F0": 9}}),
    );
    assert_eq!(out["blocked"], json!(["F0"]));
    assert_eq!(
        out["refusals"]["F0"],
        json!("more than 64 folders above it, or a cycle")
    );
}

#[test]
fn a_move_whose_held_subtree_ends_within_the_limit_lands() {
    // 3 levels below F0 end at 63 folders above the deepest one.
    let out = writes(
        vec![node("F0", Some("A59"))],
        json!({"known_nodes": chain(), "levels_below": {"F0": 3}}),
    );
    assert_eq!(out["blocked"], json!([]));
    let out = writes(
        vec![node("F0", Some("A59"))],
        json!({"known_nodes": chain(), "levels_below": {"F0": 4}}),
    );
    assert_eq!(out["blocked"], json!(["F0"]));
}

#[test]
fn without_levels_below_the_moved_folder_is_judged_alone() {
    // Web and phone send their whole state: each folder below is judged itself.
    let out = writes(
        vec![node("F0", Some("A59"))],
        json!({"known_nodes": chain()}),
    );
    assert_eq!(out["blocked"], json!([]));
}
