//! A device that holds no team log (review c02cc47 R17-R9s T2): the core's
//! `team_log_none_held`, which the desktop (`no_log_held`) and the phone
//! (`_loadTeamLog`) ask instead of each writing the rule and its message.

use serde_json::{json, Value};

fn call(op: &str, input: Value) -> Value {
    let out: Value =
        serde_json::from_str(&sezam_sync_core::json::call(op, &input.to_string())).unwrap();
    assert!(out.get("error").is_none(), "{op}: {out}");
    out["ok"].clone()
}

#[test]
fn a_device_that_never_held_a_log_has_none() {
    assert!(call("team_log_none_held", json!({})).is_null());
    assert!(call(
        "team_log_none_held",
        json!({"forgotten": [], "who": "this phone"})
    )
    .is_null());
}

#[test]
fn a_device_that_left_a_log_waits_for_the_new_one() {
    let out = call(
        "team_log_none_held",
        json!({"forgotten": ["a".repeat(64)], "who": "this phone"}),
    );
    assert_eq!(out["cause"], "left_earlier_log");
    assert_eq!(out["what"], "none");
    // INV-8: nothing to forget; the team's new log is the way out.
    assert_eq!(out["forget"], false);
    let detail = out["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("this phone holds no team log and left an earlier team log: "),
        "{detail}"
    );
    assert!(detail.ends_with("its confirmed founder"), "{detail}");
}

#[test]
fn the_pull_and_the_device_name_the_same_wait() {
    let left = call("team_log_none_held", json!({"forgotten": ["b".repeat(64)]}));
    let pulled = call(
        "team_log_follow_plan",
        json!({"head": null, "local": null, "pins": [], "pinned_genesis": null,
               "confirmed_genesis": null, "left_earlier_log": true}),
    );
    let wait = |s: &str| s.split(": ").last().unwrap().to_string();
    assert_eq!(
        wait(left["detail"].as_str().unwrap()),
        wait(pulled["refused"]["detail"].as_str().unwrap())
    );
}

#[test]
fn unknown_fields_are_refused() {
    let out: Value = serde_json::from_str(&sezam_sync_core::json::call(
        "team_log_none_held",
        &json!({"forgotten": [], "founding": true}).to_string(),
    ))
    .unwrap();
    assert!(out.get("error").is_some(), "{out}");
}
