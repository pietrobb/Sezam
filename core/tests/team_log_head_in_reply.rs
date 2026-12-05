//! Review 11 R11-P2-6: the core reads a server reply's team log head from
//! the reply's text, so a seq written 2.0 (which the page's JSON.parse reads
//! as 2) is refused on the page as on the desktop and the phone.

use serde_json::{json, Value};

use sezam_sync_core::teamlog::follow::{head_check, head_in_reply};

const HASH: &str = "ab";

fn reply(seq: &str) -> String {
    let hash = HASH.repeat(32);
    format!(
        r#"{{"records": [], "head": {{"genesis_hash": "{hash}", "hash": "{hash}", "seq": {seq}}}}}"#
    )
}

fn refused(head: &Value) -> bool {
    !head_check(head).is_null()
}

#[test]
fn a_whole_seq_is_the_head_as_sent() {
    let head = head_in_reply(&reply("2"), "head").unwrap();
    assert_eq!(head["seq"], json!(2));
    assert!(!refused(&head));
}

#[test]
fn a_seq_that_is_no_whole_number_is_refused() {
    for seq in ["2.0", "2.5", "2e0", "-1", "1e300"] {
        let head = head_in_reply(&reply(seq), "head").unwrap();
        assert!(refused(&head), "{seq}: {head}");
    }
}

#[test]
fn no_head_is_no_log_and_a_broken_reply_is_an_error() {
    assert_eq!(
        head_in_reply(r#"{"head": null}"#, "head").unwrap(),
        Value::Null
    );
    assert_eq!(head_in_reply("{}", "team_log_head").unwrap(), Value::Null);
    assert!(head_in_reply("{", "head").is_err());
}
