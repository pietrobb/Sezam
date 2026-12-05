//! U9 (SM18) in the core: a pulled tombstone over a copy this device holds
//! deleted is judged by the key that copy is sealed with, as a live copy's is.
//! Without it a member with only read access in a team folder deletes its
//! object again and the log has no say (tests/test_rekey_tombstone_over_refused_copy_sm18.py
//! on the desktop; mutant T1 in scripts/mutants.py).
//!
//! The cases asked through authority_unauthorized_writes are the shared
//! vectors tests/vectors/authority_tombstone.json (tests/authority_tombstone_vectors.py;
//! review 11 R11-P2-4: the Python binding and the web module answer them
//! too, tests/test_r11_p2_4_core_vectors_on_bindings.py).

use std::path::PathBuf;

use serde_json::{json, Value};

const OWN: &str = "01JM0000000000000000000002"; // write access in F1
const READER: &str = "01JM0000000000000000000003"; // read access in F1
const FORMER_ADMIN: &str = "01JM0000000000000000000001";
const F1: &str = "01JF0000000000000000000001";
const D1: &str = "01JD0000000000000000000001"; // F1's key in the log
const D2: &str = "01JD0000000000000000000002"; // F1's key READER made while admin
const D4: &str = "01JD0000000000000000000004"; // F1's next key, by OWN

fn vectors(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../tests/vectors/{name}"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// teams[0] of the shared authority vectors: F1 sealed with D1, OWN writes, READER reads.
fn team() -> Value {
    vectors("authority.json")["teams"][0].clone()
}

#[test]
fn every_tombstone_vector() {
    let cases = vectors("authority_tombstone.json")["cases"].clone();
    let cases = cases.as_array().unwrap();
    assert!(cases.len() >= 9);
    for case in cases {
        let out: Value = serde_json::from_str(&sezam_sync_core::json::call(
            "authority_unauthorized_writes",
            &case["input"].to_string(),
        ))
        .unwrap();
        assert!(out.get("error").is_none(), "{out}");
        let field = case["field"].as_str().unwrap();
        assert_eq!(out["ok"][field], case["expect"], "{}", case["name"]);
    }
}

/// Stateful-deep 46608917972: an admin who held F1's key by an envelope
/// re-keyed it and sealed its trash again, signed by it; it handed the role
/// back (a former admin of F1 now, with read access). Its tombstone, pulled,
/// counts as its live copies do (item_refusal); a push of it does not.
#[test]
fn a_former_admins_pulled_tombstone_is_applied_its_push_is_not() {
    let mut team = team();
    team["former_admins"] = json!({F1: [READER]});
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
