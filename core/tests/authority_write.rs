//! The push rule (design §4.3.4-6) in the core: the log's verdict on one
//! folder or item about to be sent (web, phone, desktop) or taken (server),
//! before it was composed four times (assertTeamLogAllowsWrite, teamLogVerdict,
//! sync.py _team_log_refusal; docs/CORE_UNIFICATION.md U5). Team 1 of
//! tests/vectors/authority.json: folder F1 under key D1, W may write there, R
//! only read (team 0: F1 waits for a re-key).

use serde_json::{json, Value};

const W: &str = "01JM0000000000000000000002";
const R: &str = "01JM0000000000000000000003";
const F1: &str = "01JF0000000000000000000001";
const D1: &str = "01JD0000000000000000000001";
const SUB: &str = "01JNODE0000000000000000001";
const TOP: &str = "01JNODE0000000000000000002";
const ITEM: &str = "01JENTRY000000000000000001";
const OWN_KEY: &str = "01JPDEK0000000000000000001";

fn team_at(i: usize) -> Value {
    let v: Value =
        serde_json::from_str(include_str!("../../tests/vectors/authority.json")).unwrap();
    v["teams"][i].clone()
}

fn team() -> Value {
    team_at(1)
}

fn call(op: &str, input: Value) -> Value {
    let out: Value =
        serde_json::from_str(&sezam_sync_core::json::call(op, &input.to_string())).unwrap();
    assert!(out.get("error").is_none(), "{out}");
    out["ok"].clone()
}

fn item(parent: &str, signer: &str, dek_id: Option<&str>, deleted: bool) -> Value {
    json!({"id": ITEM, "object_type": "entry", "parent_ref": parent, "signer": signer,
           "dek_id": dek_id, "is_deleted": deleted})
}

fn key(id: &str, signer: &str) -> Value {
    json!({"id": id, "object_type": "dek", "parent_ref": null, "signer": signer})
}

/// The tree: SUB below team folder F1, TOP outside every team folder.
fn tree() -> Vec<Value> {
    vec![
        json!({"id": F1, "object_type": "node", "parent_ref": null}),
        json!({"id": SUB, "object_type": "node", "parent_ref": F1}),
        json!({"id": TOP, "object_type": "node", "parent_ref": null}),
    ]
}

fn verdict(object: Value, more: Vec<Value>) -> (bool, Value) {
    let mut objects = tree();
    objects.extend(more);
    let out = call(
        "authority_write_refusal",
        json!({"writes": [object], "objects": objects, "team": team()}),
    )[0]
    .clone();
    (out["decided"].as_bool().unwrap(), out["refusal"].clone())
}

const NO_WRITE: &str = "team log gives no write access here";
const UNKNOWN_KEY: &str = "sealed with a key the team log does not know";

#[test]
fn below_a_team_folder_its_key_and_write_access_decide() {
    assert_eq!(
        verdict(item(SUB, W, Some(D1), false), vec![]),
        (true, Value::Null)
    );
    assert_eq!(
        verdict(item(SUB, R, Some(D1), false), vec![]),
        (true, json!(NO_WRITE))
    );
}

#[test]
fn a_push_into_a_folder_that_waits_for_a_re_key_is_refused() {
    let out = call(
        "authority_write_refusal",
        json!({"writes": [item(SUB, W, Some(D1), false)], "objects": tree(), "team": team_at(0)}),
    )[0]
    .clone();
    assert_eq!(out["refusal"], json!("folder waits for a re-key"));
}

#[test]
fn a_key_outside_the_log_is_only_the_authors_own_one() {
    let own = vec![key(OWN_KEY, W)];
    assert_eq!(
        verdict(item(SUB, W, Some(OWN_KEY), false), own.clone()),
        (true, Value::Null)
    );
    assert_eq!(
        verdict(item(SUB, R, Some(OWN_KEY), false), own),
        (true, json!(UNKNOWN_KEY))
    );
    // Not among the keys at all.
    assert_eq!(
        verdict(item(SUB, W, Some(OWN_KEY), false), vec![]),
        (true, json!(UNKNOWN_KEY))
    );
}

#[test]
fn outside_every_team_folder_under_a_key_it_does_not_know_the_log_has_no_say() {
    assert_eq!(
        verdict(item(TOP, R, Some(OWN_KEY), false), vec![]),
        (false, Value::Null)
    );
    // A team key decides even there.
    assert!(verdict(item(TOP, R, Some(D1), false), vec![]).0);
}

#[test]
fn a_removal_needs_write_access_where_it_was() {
    let held = vec![item(SUB, W, Some(D1), false)];
    assert_eq!(
        verdict(item(SUB, R, None, true), held.clone()),
        (true, json!(NO_WRITE))
    );
    assert_eq!(verdict(item(SUB, W, None, true), held), (true, Value::Null));
}

#[test]
fn moving_out_of_a_team_folder_needs_write_there_unless_it_is_ones_own() {
    let held = vec![item(SUB, R, Some(D1), false)];
    assert_eq!(
        verdict(item(TOP, R, Some(D1), false), held),
        (true, json!(NO_WRITE))
    );
    // TL7: one's own personal object (its own key, before and now) may leave.
    let own = vec![item(SUB, R, Some(OWN_KEY), false), key(OWN_KEY, R)];
    assert_eq!(
        verdict(item(TOP, R, Some(OWN_KEY), false), own),
        (false, Value::Null)
    );
}

#[test]
fn moving_out_someone_elses_personal_object_is_refused_on_push() {
    // The server's rule (review c78fd19): the key must be the author's.
    let theirs = vec![item(SUB, W, Some(OWN_KEY), false), key(OWN_KEY, W)];
    assert_eq!(
        verdict(item(TOP, R, Some(OWN_KEY), false), theirs),
        (true, json!(NO_WRITE))
    );
}

#[test]
fn a_tombstone_that_moves_out_moves_as_a_live_write_on_push() {
    // Review c78fd19 (#1): sealed with W's own key, R still may not take it out.
    let theirs = vec![item(SUB, W, Some(OWN_KEY), false), key(OWN_KEY, W)];
    assert_eq!(
        verdict(item(TOP, R, None, true), theirs),
        (true, json!(NO_WRITE))
    );
    let own = vec![item(SUB, R, Some(OWN_KEY), false), key(OWN_KEY, R)];
    assert_eq!(verdict(item(TOP, R, None, true), own), (true, Value::Null));
}

#[test]
fn a_pulled_copy_is_judged_as_unauthorized_writes_judges_it() {
    let pulled = |object: Value, more: Vec<Value>, team: Value| {
        let mut objects = tree();
        objects.extend(more);
        call(
            "authority_write_refusal",
            json!({"writes": [object], "objects": objects, "team": team, "sealing": false}),
        )[0]["refusal"]
            .clone()
    };
    // Written before the folder waited for a re-key.
    assert_eq!(
        pulled(item(SUB, W, Some(D1), false), vec![], team_at(0)),
        Value::Null
    );
    let theirs = vec![item(SUB, W, Some(OWN_KEY), false), key(OWN_KEY, W)];
    assert_eq!(
        pulled(item(TOP, R, Some(OWN_KEY), false), theirs, team()),
        Value::Null
    );
}

#[test]
fn the_team_folder_above_a_node() {
    let parents = json!({SUB: F1, F1: null, TOP: null});
    let above = |node: Value| {
        call(
            "authority_team_folder_above",
            json!({"node_id": node, "parents": parents, "team": team()}),
        )
    };
    assert_eq!(above(json!(SUB)), json!(F1));
    assert_eq!(above(json!(F1)), json!(F1));
    assert_eq!(above(json!(TOP)), Value::Null);
    assert_eq!(above(Value::Null), Value::Null);
}

const F2: &str = "01JF0000000000000000000002";
const D2: &str = "01JD0000000000000000000002";
const D3: &str = "01JD0000000000000000000003";

/// Team 1 with a second team folder F2 (key D2, W writes there) and W made
/// a reader of F1: in the window before F1's next key, or after it (`rekeyed`:
/// D3 replaced D1 and W is no former writer of F1 any more).
fn demoted(rekeyed: bool) -> Value {
    let mut t = team();
    t["access"][F1][W] = json!("read");
    t["access"][F2] = json!({W: "write"});
    t["folders"][F2] = json!([{"author": "01JM0000000000000000000001", "dek_id": D2}]);
    t["dek_index"][D2] = json!([F2, 0]);
    if rekeyed {
        t["folders"][F1]
            .as_array_mut()
            .unwrap()
            .push(json!({"author": "01JM0000000000000000000001", "dek_id": D3}));
        t["dek_index"][D3] = json!([F1, 1]);
    } else {
        t["former_writers"] = json!({F1: [W]});
        t["stale"] = json!({F1: ["01JM0000000000000000000001"]});
    }
    t
}

fn moved_to_f2(team: Value, held: Value, sealing: bool) -> Value {
    let mut objects = tree();
    objects.push(json!({"id": F2, "object_type": "node", "parent_ref": null}));
    objects.push(held);
    call(
        "authority_write_refusal",
        json!({"writes": [item(F2, W, Some(D2), false)], "objects": objects, "team": team,
               "sealing": sealing}),
    )[0]["refusal"]
        .clone()
}

#[test]
fn a_move_out_made_while_its_author_could_write_is_followed_and_never_pushed_again() {
    // phone-demote review 1 B1: W moved the item from F1 to F2 while W could
    // write F1. Pulled in the window (W lowered while D1 is current), or after
    // F1's next key by a device still holding the item under D1, it is taken;
    // pushed by W now, it is not.
    let held = item(SUB, W, Some(D1), false);
    assert_eq!(
        moved_to_f2(demoted(false), held.clone(), false),
        Value::Null
    );
    assert_eq!(
        moved_to_f2(demoted(false), held.clone(), true),
        json!(NO_WRITE)
    );
    assert_eq!(moved_to_f2(demoted(true), held.clone(), false), Value::Null);
    assert_eq!(moved_to_f2(demoted(true), held, true), json!(NO_WRITE));
    // Held under F1's current key, it is part of F1: W may not take it out.
    let current = item(SUB, "01JM0000000000000000000001", Some(D3), false);
    assert_eq!(moved_to_f2(demoted(true), current, false), json!(NO_WRITE));
}

/// phone-demote review 2 B1: W's device holds the item in F1/SUB under W's
/// own key OWN_KEY (a copy taken as W's: own key, write access), with its
/// signer (page, phone) or none (the desktop's held row); `mover`'s pulled
/// copy puts it in F2. `state`: W writes F1, is lowered in the window, or
/// after F1's next key; `key_signer`: who this device knows signed OWN_KEY.
fn own_key_copy_moved(state: &str, mover: &str, page: bool, key_signer: Option<&str>) -> Value {
    let mut t = demoted(state == "rekeyed");
    t["access"][F2][R] = json!("write");
    if state == "writer" {
        t["access"][F1][W] = json!("write");
        t["former_writers"] = json!({});
        t["stale"] = json!({});
    }
    let nodes = vec![
        json!({"id": F1, "object_type": "node", "parent_ref": null}),
        json!({"id": SUB, "object_type": "node", "parent_ref": F1}),
        json!({"id": F2, "object_type": "node", "parent_ref": null}),
    ];
    let mut held = item(SUB, W, Some(OWN_KEY), false);
    if !page {
        held.as_object_mut().unwrap().remove("signer");
    }
    let mut previous = nodes.clone();
    previous.push(held);
    let mut context = json!({"known_nodes": nodes, "vouched": []});
    if let Some(s) = key_signer {
        context["personal_dek_signers"] = json!({OWN_KEY: s});
    }
    let out = call(
        "authority_unauthorized_writes",
        json!({"objects": [item(F2, mover, Some(D2), false)], "own_user_id": W,
               "previous": previous, "context": context, "team": t}),
    );
    out["refusals"].get(ITEM).cloned().unwrap_or(Value::Null)
}

#[test]
fn a_held_own_key_copy_naming_no_signer_is_its_keys_owners() {
    for page in [false, true] {
        // A writer's (or a former writer's, in the window) own-key copy is
        // part of F1: a reader there does not take it out.
        assert_eq!(
            own_key_copy_moved("writer", R, page, Some(W)),
            json!(NO_WRITE)
        );
        assert_eq!(
            own_key_copy_moved("window", R, page, Some(W)),
            json!(NO_WRITE)
        );
        // W's own move out, made while W could write, is followed after the
        // re-key too (W's copy there is no part of F1 any more).
        assert_eq!(own_key_copy_moved("rekeyed", W, page, Some(W)), Value::Null);
    }
    // Its signer not known at all: part of F1.
    assert_eq!(
        own_key_copy_moved("writer", R, false, None),
        json!(NO_WRITE)
    );
}

#[test]
fn the_write_refusal_judges_a_held_own_key_copy_by_its_keys_signer() {
    // authority_write_refusal's pulled rule (sealing false), OWN_KEY's record
    // among the objects: W's own move out is followed after the re-key, a
    // reader's out of W's copy is refused while W writes F1.
    let held = item(SUB, W, Some(OWN_KEY), false);
    let mut no_signer = held.clone();
    no_signer.as_object_mut().unwrap().remove("signer");
    let ask = |team: Value, held: Value, mover: &str| {
        let mut objects = tree();
        objects.push(json!({"id": F2, "object_type": "node", "parent_ref": null}));
        objects.push(held);
        objects.push(key(OWN_KEY, W));
        call(
            "authority_write_refusal",
            json!({"writes": [item(F2, mover, Some(D2), false)], "objects": objects,
                   "team": team, "sealing": false}),
        )[0]["refusal"]
            .clone()
    };
    assert_eq!(ask(demoted(true), no_signer.clone(), W), Value::Null);
    let mut writer = demoted(false);
    writer["access"][F1][W] = json!("write");
    writer["access"][F2][R] = json!("write");
    assert_eq!(ask(writer.clone(), no_signer, R), json!(NO_WRITE));
    assert_eq!(ask(writer, held, R), json!(NO_WRITE));
}

#[test]
fn a_held_copy_naming_no_signer_under_a_key_with_a_parent_stays_part_of_the_folder() {
    // phone-demote review 3 N1 (AM2): only an account's own key (no parent)
    // says who signed a held copy naming no signer. A key record with a
    // parent says nothing about the copy, so the copy's signer is not known
    // and the copy stays part of F1: a reader's pulled move out of it is
    // refused, and so is W's after F1's next key.
    let mut held = item(SUB, W, Some(OWN_KEY), false);
    held.as_object_mut().unwrap().remove("signer");
    let ask = |team: Value, mover: &str, key_signer: &str| {
        let mut objects = tree();
        objects.push(json!({"id": F2, "object_type": "node", "parent_ref": null}));
        objects.push(held.clone());
        let mut k = key(OWN_KEY, key_signer);
        k["parent_ref"] = json!(SUB);
        objects.push(k);
        call(
            "authority_write_refusal",
            json!({"writes": [item(F2, mover, Some(D2), false)], "objects": objects,
                   "team": team, "sealing": false}),
        )[0]["refusal"]
            .clone()
    };
    let mut writer = demoted(false);
    writer["access"][F1][W] = json!("write");
    writer["access"][F2][R] = json!("write");
    assert_eq!(ask(writer, R, R), json!(NO_WRITE));
    assert_eq!(ask(demoted(true), W, W), json!(NO_WRITE));
}
