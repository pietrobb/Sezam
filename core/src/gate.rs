//! May a pull reply be applied, where does the cursor go, and does the state
//! at an unchanged checkpoint still match.
//!
//! Ported from the desktop (`sync_pull.PullMixin.pull`,
//! `sync_state._check_rollback`); the web (`pullWebDelta`) and the phone
//! (`SyncService._pull`) make the same checks.

use serde::{Deserialize, Serialize};

/// What the client stored at its last applied pull (S2: the only pull state).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    /// Cursor: the commit_seq the next delta pull starts after.
    pub seq: i64,
    /// Token of the commit this client saw at its anchor seq, sent as
    /// check_token; the server answers the token it holds for that seq now.
    #[serde(default)]
    pub anchor_token: Option<String>,
    /// State hash of the server-confirmed objects at `seq`.
    #[serde(default)]
    pub state_hash: Option<String>,
}

/// The parts of a pull reply the gate reads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplyHead {
    #[serde(default)]
    pub head_commit_seq: Option<i64>,
    #[serde(default)]
    pub check_token: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "gate", rename_all = "snake_case")]
pub enum Gate {
    /// Apply the reply.
    Apply,
    /// The server's head is behind the checkpoint: restored from a backup.
    HeadBehind { head: i64, checkpoint: i64 },
    /// The server holds another commit under the anchor seq: restored from a
    /// backup and pushed past the checkpoint again (desktop SM7, web SM71).
    Reissued,
    /// A rollback was seen before and not yet accepted: a delta pull would
    /// skip what the server committed again under numbers already passed.
    /// Only without an anchor: with one, a reply matching it clears the flag.
    RollbackPending,
    /// R11-P0-4 (review 11 of de4a8891): this one reply shows a rollback.
    /// One unsigned reply does not set the flag: fetch the head again and
    /// ask with `recheck`.
    Recheck,
}

/// The gate before a pull reply is applied.
///
/// `recheck`: this reply is the fresh fetch after one that showed a
/// rollback. `rollback_pending`: the device's flag (set by a confirmed
/// rollback, or by a push reply). `Apply` clears the flag: the server
/// still holds the commit this device saw at its anchor seq.
pub fn gate(
    checkpoint: &Checkpoint,
    reply: &ReplyHead,
    rollback_pending: bool,
    recheck: bool,
) -> Gate {
    let anchor = checkpoint
        .anchor_token
        .as_deref()
        .filter(|anchor| !anchor.is_empty());
    let shown = match reply.head_commit_seq {
        Some(head) if head < checkpoint.seq => Some(Gate::HeadBehind {
            head,
            checkpoint: checkpoint.seq,
        }),
        _ => anchor
            .filter(|anchor| reply.check_token.as_deref() != Some(*anchor))
            .map(|_| Gate::Reissued),
    };
    match shown {
        Some(_) if !recheck && !rollback_pending => Gate::Recheck,
        Some(rollback) => rollback,
        // Nothing to compare the flag against: it stays.
        None if rollback_pending && anchor.is_none() => Gate::RollbackPending,
        None => Gate::Apply,
    }
}

/// The cursor after an applied pull: it never moves back.
pub fn next_cursor(last_seq: i64, max_commit_seq: i64) -> i64 {
    max_commit_seq.max(last_seq)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum StateCheck {
    Ok,
    /// The reply ends below the stored checkpoint.
    Rollback {
        seq: i64,
        stored: i64,
    },
    /// Same seq, other server-confirmed state: the server changed history.
    Mismatch {
        seq: i64,
    },
}

/// The state a pull reply leads to, as the client computed it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub max_commit_seq: i64,
    /// Hash over every object the client holds (tombstones, keys, audit).
    pub state_hash: String,
    /// The reply brought objects the server sent now, not only writes this
    /// client held back and applies again (which change the state here
    /// without a new commit there).
    pub served: bool,
}

/// Compare the state after applying a reply with the stored checkpoint.
pub fn check_state(stored: Option<&Checkpoint>, candidate: &Candidate) -> StateCheck {
    let Some(stored) = stored else {
        return StateCheck::Ok;
    };
    let seq = candidate.max_commit_seq;
    // Writes applied again alone change the state at an unchanged seq here,
    // not there; a lower seq is a rollback whatever the reply brought (the
    // phone's rule, kept).
    if seq > stored.seq || (seq == stored.seq && !candidate.served) {
        return StateCheck::Ok;
    }
    let same = seq == stored.seq
        && stored
            .state_hash
            .as_deref()
            .is_none_or(|hash| hash.is_empty() || hash == candidate.state_hash);
    if same {
        return StateCheck::Ok;
    }
    if seq < stored.seq {
        StateCheck::Rollback {
            seq,
            stored: stored.seq,
        }
    } else {
        StateCheck::Mismatch { seq }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cp(seq: i64, token: Option<&str>) -> Checkpoint {
        Checkpoint {
            seq,
            anchor_token: token.map(str::to_string),
            state_hash: Some("h".into()),
        }
    }

    fn reply(head: Option<i64>, token: Option<&str>) -> ReplyHead {
        ReplyHead {
            head_commit_seq: head,
            check_token: token.map(str::to_string),
        }
    }

    #[test]
    fn a_head_behind_the_checkpoint_twice_is_a_restore() {
        let behind = reply(Some(4), Some("t9"));
        assert_eq!(
            gate(&cp(9, Some("t9")), &behind, false, false),
            Gate::Recheck
        );
        assert_eq!(
            gate(&cp(9, Some("t9")), &behind, false, true),
            Gate::HeadBehind {
                head: 4,
                checkpoint: 9
            }
        );
    }

    #[test]
    fn another_commit_under_the_anchor_seq_twice_is_a_restore() {
        // SM7 / SM71: the head moved past the checkpoint again.
        for token in [Some("other"), None] {
            let other = reply(Some(12), token);
            assert_eq!(
                gate(&cp(9, Some("t9")), &other, false, false),
                Gate::Recheck
            );
            assert_eq!(
                gate(&cp(9, Some("t9")), &other, false, true),
                Gate::Reissued
            );
            // The flag already set: no second fetch.
            assert_eq!(
                gate(&cp(9, Some("t9")), &other, true, false),
                Gate::Reissued
            );
        }
    }

    #[test]
    fn a_consistent_reply_clears_a_pending_rollback() {
        assert_eq!(
            gate(
                &cp(9, Some("t9")),
                &reply(Some(12), Some("t9")),
                true,
                false
            ),
            Gate::Apply
        );
        // Without an anchor nothing shows the server kept the commit.
        assert_eq!(
            gate(&cp(9, None), &reply(Some(12), None), true, false),
            Gate::RollbackPending
        );
    }

    #[test]
    fn a_matching_reply_is_applied() {
        assert_eq!(
            gate(
                &cp(9, Some("t9")),
                &reply(Some(12), Some("t9")),
                false,
                false
            ),
            Gate::Apply
        );
        assert_eq!(
            gate(
                &cp(9, Some("t9")),
                &reply(Some(12), Some("t9")),
                false,
                true
            ),
            Gate::Apply
        );
        // No anchor yet (first pull): nothing to compare.
        assert_eq!(
            gate(&cp(0, None), &reply(Some(3), None), false, false),
            Gate::Apply
        );
    }

    #[test]
    fn the_cursor_goes_to_what_was_seen_and_never_back() {
        assert_eq!(next_cursor(0, 7), 7);
        assert_eq!(next_cursor(5, 7), 7);
        assert_eq!(next_cursor(9, 7), 9);
    }

    fn candidate(seq: i64, hash: &str, served: bool) -> Candidate {
        Candidate {
            max_commit_seq: seq,
            state_hash: hash.into(),
            served,
        }
    }

    #[test]
    fn the_state_at_an_unchanged_seq_must_match() {
        let stored = cp(9, None);
        let check = |c: Candidate| check_state(Some(&stored), &c);
        assert_eq!(check(candidate(9, "h", true)), StateCheck::Ok);
        assert_eq!(
            check(candidate(9, "x", true)),
            StateCheck::Mismatch { seq: 9 }
        );
        assert_eq!(
            check(candidate(7, "h", true)),
            StateCheck::Rollback { seq: 7, stored: 9 }
        );
        assert_eq!(check(candidate(10, "x", false)), StateCheck::Ok);
        assert_eq!(check(candidate(10, "x", true)), StateCheck::Ok);
        assert_eq!(
            check(candidate(7, "h", false)),
            StateCheck::Rollback { seq: 7, stored: 9 }
        );
    }

    #[test]
    fn writes_applied_again_alone_are_not_a_mismatch() {
        // Only held-back writes re-judged: the state changed here, not there.
        assert_eq!(
            check_state(Some(&cp(9, None)), &candidate(9, "x", false)),
            StateCheck::Ok
        );
        assert_eq!(check_state(None, &candidate(9, "x", true)), StateCheck::Ok);
    }
}
