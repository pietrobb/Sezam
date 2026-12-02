//! U9 (SM18) in the core: a pulled tombstone over a copy this device holds
//! deleted is judged by the key that copy is sealed with, as a live copy's is.
//! Without it a member with only read access in a team folder deletes its
//! object again and the log has no say (tests/test_rekey_tombstone_over_refused_copy_sm18.py
//! on the desktop; mutant T1 in scripts/mutants.py).

use std::path::PathBuf;

use serde_json::{json, Value};

const OWN: &str = "01JM0000000000000000000002"; // write access in F1
const READER: &str = "01JM0000000000000000000003"; // read access in F1
const FORMER_ADMIN: &str = "01JM0000000000000000000001";
const F1: &str = "01JF0000000000000000000001";
const D1: &str = "01JD0000000000000000000001"; // F1's key in the log
const ITEM: &str = "01JENTRY000000000000000001";

/// teams[0] of the shared authority vectors: F1 sealed with D1, OWN writes, READER reads.
fn team() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/vectors/authority.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["teams"][0].clone()
}

fn entry(signer: &str, dek_id: Option<&str>, deleted: bool) -> Value {
    json!({
        "id": ITEM, "object_type": "entry", "parent_ref": F1, "signer": signer,
        "access_level": null, "target_user_id": null, "is_deleted": deleted as u8,
        "dek_id": dek_id,
    })
}

fn blocked(signer: &str, held_deleted: bool) -> Value {
    let input = json!({
        "objects": [entry(signer, None, true)],
        "own_user_id": OWN,
        "team": team(),
        "team_admins": null,
        "previous": [entry(FORMER_ADMIN, Some(D1), held_deleted)],
    });
    let out: Value = serde_json::from_str(&sezam_sync_core::json::call(
        "authority_unauthorized_writes",
        &input.to_string(),
    ))
    .unwrap();
    assert!(out.get("error").is_none(), "{out}");
    out["ok"]["by_team_log"].clone()
}

#[test]
fn a_readers_tombstone_over_a_held_tombstone_is_refused_by_the_log() {
    assert_eq!(blocked(READER, true), json!([ITEM]));
}

#[test]
fn as_over_a_live_copy() {
    assert_eq!(blocked(READER, false), json!([ITEM]));
}

#[test]
fn a_writers_tombstone_over_a_held_tombstone_is_applied() {
    assert_eq!(blocked(OWN, true), json!([]));
}

/// Stateful-deep 46608917972: an admin who held F1's key by an envelope
/// re-keyed it and sealed its trash again, signed by it; it handed the role
/// back (a former admin of F1 now, with read access). Its tombstone, pulled,
/// counts as its live copies do (item_refusal); a push of it does not.
#[test]
fn a_former_admins_pulled_tombstone_is_applied_its_push_is_not() {
    let mut team = team();
    team["former_admins"] = json!({F1: [READER]});
    let input = json!({
        "objects": [entry(READER, None, true)],
        "own_user_id": OWN,
        "team": team.clone(),
        "team_admins": null,
        "previous": [entry(OWN, Some(D1), false)],
    });
    let out: Value = serde_json::from_str(&sezam_sync_core::json::call(
        "authority_unauthorized_writes",
        &input.to_string(),
    ))
    .unwrap();
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(out["ok"]["by_team_log"], json!([]));

    let state: sezam_sync_core::teamlog::State = serde_json::from_value(team).unwrap();
    use sezam_sync_core::teamlog::rules::tombstone_refusal;
    assert_eq!(
        tombstone_refusal(&state, READER, Some(D1), None, false),
        None
    );
    assert!(tombstone_refusal(&state, READER, Some(D1), None, true).is_some());
    // An account that left the organisation does not count.
    let mut gone = state.clone();
    gone.members.get_mut(READER).unwrap().active = false;
    assert!(tombstone_refusal(&gone, READER, Some(D1), None, false).is_some());
}

const D2: &str = "01JD0000000000000000000002"; // F1's key READER made while admin
const D4: &str = "01JD0000000000000000000004"; // F1's next key, by OWN

/// #518 (saved programs p515, sa3 on 0120ced): the former admin's re-key
/// sealed F1's trash with D2 and signed it; once F1 had its next key D4 the
/// role going back no longer counted, so a device that pulled that tombstone
/// later (a page, a desktop holding the live copy) refused it and kept a
/// copy it could not open, while those that pulled it before took it. A
/// tombstone sealed with a key of that folder its author made counts for
/// good; a push of it, another author, another folder's key do not.
#[test]
fn a_tombstone_sealed_with_its_authors_own_key_stays_applied_after_the_next_key() {
    let mut team = team();
    team["folders"][F1] = json!([
        {"author": FORMER_ADMIN, "dek_id": D1},
        {"author": READER, "dek_id": D2},
        {"author": OWN, "dek_id": D4},
    ]);
    team["dek_index"][D2] = json!([F1, 1]);
    team["dek_index"][D4] = json!([F1, 2]);
    let input = json!({
        "objects": [entry(READER, Some(D2), true)],
        "own_user_id": OWN,
        "team": team.clone(),
        "team_admins": null,
        "previous": [entry(OWN, Some(D1), false)],
    });
    let out: Value = serde_json::from_str(&sezam_sync_core::json::call(
        "authority_unauthorized_writes",
        &input.to_string(),
    ))
    .unwrap();
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(out["ok"]["by_team_log"], json!([]));

    let state: sezam_sync_core::teamlog::State = serde_json::from_value(team).unwrap();
    use sezam_sync_core::teamlog::rules::tombstone_refusal;
    assert_eq!(
        tombstone_refusal(&state, READER, Some(D1), Some(D2), false),
        None
    );
    assert!(tombstone_refusal(&state, READER, Some(D1), Some(D2), true).is_some());
    assert!(tombstone_refusal(&state, READER, Some(D1), Some(D4), false).is_some());
    assert!(tombstone_refusal(&state, READER, Some(D1), None, false).is_some());
    let other = "01JD0000000000000000000003"; // F2's key
    let mut f2 = state.clone();
    f2.folders.get_mut("01JF0000000000000000000002").unwrap()[0].author = READER.to_string();
    assert!(tombstone_refusal(&f2, READER, Some(D1), Some(other), false).is_some());
    let mut gone = state.clone();
    gone.members.get_mut(READER).unwrap().active = false;
    assert!(tombstone_refusal(&gone, READER, Some(D1), Some(D2), false).is_some());
}

// TL7: with a log only the owner removes from a personal tree (mutant P2).
const TOP: &str = "01JNODE0000000000000000001";
const PERSONAL: &str = "01JNODE0000000000000000002";
const OWNER: &str = "01JM0000000000000000000004";

fn removal_blocked(signer: &str, with_log: bool) -> Value {
    let input = json!({
        "objects": [{
            "id": ITEM, "object_type": "entry", "parent_ref": PERSONAL, "signer": signer,
            "access_level": null, "target_user_id": null, "is_deleted": 1, "dek_id": null,
        }],
        "own_user_id": OWN,
        "team": if with_log { team() } else { Value::Null },
        "team_admins": null,
        "context": {
            "known_nodes": [
                {"id": TOP, "object_type": "node", "parent_ref": null},
                {"id": PERSONAL, "object_type": "node", "parent_ref": TOP},
            ],
            "personal_trees": {PERSONAL: OWNER},
        },
    });
    let out: Value = serde_json::from_str(&sezam_sync_core::json::call(
        "authority_unauthorized_writes",
        &input.to_string(),
    ))
    .unwrap();
    assert!(out.get("error").is_none(), "{out}");
    out["ok"]["blocked"].clone()
}

#[test]
fn with_a_log_another_member_does_not_remove_from_a_personal_tree() {
    assert_eq!(removal_blocked(READER, true), json!([ITEM]));
}

#[test]
fn the_owner_does_and_without_a_log_only_this_account_does() {
    assert_eq!(removal_blocked(OWNER, true), json!([]));
    // ROOT_CAUSE_PLAN S6: without a log there is no other account.
    assert_eq!(removal_blocked(READER, false), json!([ITEM]));
    assert_eq!(removal_blocked(OWN, false), json!([]));
}
