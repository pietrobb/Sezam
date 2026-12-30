//! R1 (docs/ROOT_CAUSE_PLAN.md INV-7): whether a key this device kept in its
//! append-only store may be used to open what it sealed. One decision for the
//! desktop (`src/sezam/vault/key_store.py`), and later the page and the phone
//! (docs/ROOT_CAUSE_PLAN.md R1; plan WP8/WP10).
//!
//! The store only keeps bytes a device opened under authority; it adds no
//! authority. Every use is decided here against the confirmed team log, with
//! the binding the row was kept under (the `folder.key` record that named the
//! key: genesis, folder, author; never the generation, review C5c: a record
//! re-created by fork-follow keeps author, key and bytes but not its gen):
//!
//! 1. a quarantined row is never used;
//! 2. a key the log does not name opens only as a personal one (kept unbound);
//!    a row bound to a team record the confirmed log no longer has is inert;
//! 3. a key the log names opens only while the log lets this account hold or
//!    open it, and only under the record it was kept under (same genesis,
//!    folder, author). An unbound row the log now names opens only when it is
//!    this account's own key (source `created`/`kek`) and the record's author
//!    is this account (review C5a: its provenance is written once, then).
//!
//! Sealing is never decided here: the key a write goes out under is the log's
//! current key for its folder, and `item_refusal` refuses an old generation.

use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// how the device first opened it: kek | envelope | archive | created | import
    pub source: String,
    #[serde(deserialize_with = "crate::present")]
    pub genesis: Option<String>,
    #[serde(deserialize_with = "crate::present")]
    pub folder: Option<String>,
    #[serde(deserialize_with = "crate::present")]
    pub author: Option<String>,
    /// held | quarantined
    pub state: String,
}

/// The confirmed log's record for the key, when the log names it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Named {
    pub genesis: String,
    pub folder: String,
    pub author: String,
    /// the log lets this account hold the key, or open it as a replaced one
    pub may_use: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldKeyUseIn {
    pub entry: Entry,
    #[serde(deserialize_with = "crate::present")]
    pub named: Option<Named>,
    pub user: String,
}

const SOURCES: [&str; 5] = ["kek", "envelope", "archive", "created", "import"];

fn inert(reason: &str) -> Value {
    json!({"use": "inert", "reason": reason})
}

/// `{"use": "open"}`, `{"use": "inert", "reason": ...}` or
/// `{"use": "quarantined"}`. An unknown source or state is refused (INV-5).
pub fn held_key_use(i: &HeldKeyUseIn) -> Result<Value, String> {
    if !SOURCES.contains(&i.entry.source.as_str()) {
        return Err(format!("unknown source {}", i.entry.source));
    }
    match i.entry.state.as_str() {
        "quarantined" => return Ok(json!({"use": "quarantined"})),
        "held" => {}
        other => return Err(format!("unknown state {other}")),
    }
    let bound = (&i.entry.genesis, &i.entry.folder, &i.entry.author);
    let unbound = matches!(bound, (None, None, None));
    if !unbound
        && (i.entry.genesis.is_none() || i.entry.folder.is_none() || i.entry.author.is_none())
    {
        return Err("a binding is all of genesis, folder and author, or none".into());
    }
    let Some(named) = &i.named else {
        return Ok(if unbound {
            json!({"use": "open"})
        } else {
            inert("the log that named it is not the confirmed one")
        });
    };
    if !named.may_use {
        return Ok(inert("the confirmed log does not let this account hold it"));
    }
    if unbound {
        let own = matches!(i.entry.source.as_str(), "created" | "kek");
        return Ok(if own && named.author == i.user {
            json!({"use": "open"})
        } else {
            inert("kept before the log named it, and the log names another author")
        });
    }
    let same = i.entry.genesis.as_deref() == Some(named.genesis.as_str())
        && i.entry.folder.as_deref() == Some(named.folder.as_str())
        && i.entry.author.as_deref() == Some(named.author.as_str());
    Ok(if same {
        json!({"use": "open"})
    } else {
        inert("kept under another record than the one the confirmed log has")
    })
}

pub fn run(op: &str, input: &str) -> Option<Result<Value, String>> {
    if op != "held_key_use" {
        return None;
    }
    Some(
        serde_json::from_str::<HeldKeyUseIn>(input)
            .map_err(|e| format!("bad input: {e}"))
            .and_then(|i| held_key_use(&i)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(v: Value) -> Value {
        let i: HeldKeyUseIn = serde_json::from_value(v).unwrap();
        held_key_use(&i).unwrap()
    }

    #[test]
    fn a_fork_binding_is_inert_under_the_honest_log() {
        let out = ask(json!({
            "entry": {"source": "envelope", "genesis": "G", "folder": "F", "author": "E", "state": "held"},
            "named": {"genesis": "G", "folder": "F", "author": "H", "may_use": true},
            "user": "U"
        }));
        assert_eq!(out["use"], "inert");
    }

    #[test]
    fn quarantine_wins_over_everything() {
        let out = ask(json!({
            "entry": {"source": "kek", "genesis": null, "folder": null, "author": null, "state": "quarantined"},
            "named": null,
            "user": "U"
        }));
        assert_eq!(out["use"], "quarantined");
    }

    #[test]
    fn a_half_binding_is_refused() {
        let i: HeldKeyUseIn = serde_json::from_value(json!({
            "entry": {"source": "kek", "genesis": "G", "folder": null, "author": null, "state": "held"},
            "named": null,
            "user": "U"
        }))
        .unwrap();
        assert!(held_key_use(&i).is_err());
    }
}
