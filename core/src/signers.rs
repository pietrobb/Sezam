//! What a pull does with each pulled object once the client checked its
//! signature (R15-P4 rule 1, review 11 of de4a8891 R11-P1-4): a signer whose
//! keys or voucher lists did not come is a refused team for this pull, never
//! a locked vault.
//!
//! The client verifies with libsodium and says per object what it saw; the
//! outcome is decided here, the same on the web and the phone.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// One pulled object as the client checked it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checked {
    /// A key of its signer verified it, one the voucher rule lets vouch.
    pub verified: bool,
    /// Its signer is this account.
    pub own: bool,
    /// It verifies only under a signing key the log retired for its signer
    /// (#517): it waits and is judged again on every pull.
    pub retired_signed: bool,
    /// The signer's keys did not come (no answer, a 5xx, none served).
    pub keys_missing: bool,
    /// A voucher list it needed did not come.
    pub lists_missing: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Apply,
    /// Held for a retired key (#517), judged again on the next pull.
    Hold,
    /// Not applied this pull; the held copy stays as it is.
    Withhold,
    /// The pull fails: a forgery of another account's object.
    Reject,
}

/// Each object's outcome, and whether the team is refused for this pull.
pub fn outcomes(items: &[Checked]) -> (Vec<Outcome>, bool) {
    let mut team_refused = false;
    let out = items
        .iter()
        .map(|c| {
            if c.keys_missing || (c.lists_missing && !c.verified) {
                team_refused = true;
            }
            if c.verified {
                Outcome::Apply
            } else if c.retired_signed {
                Outcome::Hold
            } else if c.keys_missing || c.lists_missing || c.own {
                // This account's own objects are never a REJECT: the key its
                // password opened is the one that counts, and a copy that does
                // not verify waits instead of locking the vault.
                Outcome::Withhold
            } else {
                Outcome::Reject
            }
        })
        .collect();
    (out, team_refused)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OutcomesIn {
    items: Vec<Checked>,
}

/// The `signer_outcomes` operation; None: not it.
pub fn run(op: &str, input: &str) -> Option<Result<Value, String>> {
    if op != "signer_outcomes" {
        return None;
    }
    Some(
        serde_json::from_str::<OutcomesIn>(input)
            .map_err(|e| format!("bad input: {e}"))
            .map(|i| {
                let (outcomes, team_refused) = outcomes(&i.items);
                json!({ "outcomes": outcomes, "team_refused": team_refused })
            }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checked(f: impl FnOnce(&mut Checked)) -> Checked {
        let mut c = Checked::default();
        f(&mut c);
        c
    }

    #[test]
    fn lists_that_did_not_come_withhold_and_refuse_the_team_never_reject() {
        let (out, refused) = outcomes(&[
            checked(|c| c.lists_missing = true),
            checked(|c| {
                c.lists_missing = true;
                c.own = true;
            }),
        ]);
        assert_eq!(out, [Outcome::Withhold, Outcome::Withhold]);
        assert!(refused);
    }

    #[test]
    fn own_objects_are_never_rejected_others_forgeries_are() {
        let (out, refused) = outcomes(&[checked(|c| c.own = true), Checked::default()]);
        assert_eq!(out, [Outcome::Withhold, Outcome::Reject]);
        assert!(!refused);
    }

    #[test]
    fn a_verified_object_applies_and_missing_lists_it_did_not_need_refuse_nothing() {
        let (out, refused) = outcomes(&[checked(|c| {
            c.verified = true;
            c.lists_missing = true;
        })]);
        assert_eq!(out, [Outcome::Apply]);
        assert!(!refused);
    }

    #[test]
    fn keys_that_did_not_come_refuse_the_team_even_for_a_verified_object() {
        let (out, refused) = outcomes(&[checked(|c| {
            c.verified = true;
            c.own = true;
            c.keys_missing = true;
        })]);
        assert_eq!(out, [Outcome::Apply]);
        assert!(refused);
    }

    #[test]
    fn a_retired_key_holds() {
        let (out, _) = outcomes(&[checked(|c| {
            c.retired_signed = true;
            c.lists_missing = true;
        })]);
        assert_eq!(out, [Outcome::Hold]);
    }
}
