//! Numbers (docs/ROOT_CAUSE_PLAN.md step 4.1, tests/model/RULES.md G6): of
//! two copies of one row, or of two login records of one person, the one with
//! the higher number is the newer one. A number is the server's time when the
//! thing is sent, or one more than the last. The three programs give their
//! numbers here, the server asks here which ones it takes, and nobody else
//! decides it.

use serde::Deserialize;
use serde_json::{json, Value};

/// The highest time a number is ever made of. A clock far ahead gives this
/// one; the changes after it get one more each and stay below `HIGHEST`.
pub const HIGHEST_TIME: i64 = 1_900_000_000;
/// The highest number the server takes, except one more than its last.
pub const HIGHEST: i64 = 2_000_000_000;

/// The number a thing is sent under. `base`: the server's number of it, as
/// this device knows it (0: none). `highest`: the highest number this device
/// ever sent for it (0: none). `now`: seconds since 1 January 2026, as the
/// server said it last; not known: the number is one more than the last.
///
/// The server takes it if `base` is its number (`number_allowed`). A number
/// that would pass `HIGHEST` is base + 1: that one is always taken, so
/// nobody can push a thing to where nothing follows.
///
/// Numbers are 32 bits in the seal and in the database, so nothing here is
/// near the end of an i64; an input that is, is refused.
pub fn next_number(base: i64, highest: i64, now: Option<i64>) -> Result<i64, String> {
    let after = |n: i64| n.checked_add(1).ok_or("a number with none after it");
    let time = now.unwrap_or(0).min(HIGHEST_TIME);
    let n = after(base)?.max(after(highest)?).max(time);
    Ok(if n > HIGHEST { after(base)? } else { n })
}

/// Whether the server takes `n` for a thing whose number is `last` (0: it has
/// none). It asks nothing about the time: a clock that was wrong for an hour
/// blocks nobody.
pub fn number_allowed(n: i64, last: i64) -> bool {
    n <= HIGHEST || last.checked_add(1) == Some(n)
}

/// A login record as both sides know it: its number, and its salt, which says
/// which record it is (every new password and every new pair of personal keys
/// has a new one).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub number: i64,
    pub salt: String,
}

/// What a device does about the login record of the server: "same" (in step),
/// "take" it, "give" its own back, or "give_keys": its personal keys with the
/// password the server has.
///
/// `mine`: this device's record, or none (a new device). `replaced`: my team
/// log says that the server's personal keys were replaced by mine. The number
/// says which password counts, the log says which personal keys count.
pub fn login_step(
    mine: Option<&Record>,
    server: Option<&Record>,
    replaced: bool,
) -> Result<&'static str, String> {
    if [mine, server]
        .into_iter()
        .flatten()
        .any(|r| r.salt.is_empty())
    {
        return Err("a login record without its salt".to_string());
    }
    Ok(match (mine, server) {
        (None, None) => return Err("neither side has a login record".to_string()),
        (Some(_), None) => "give",
        (None, Some(_)) => "take",
        (Some(m), Some(s)) if m.salt == s.salt && !replaced => "same",
        (Some(m), Some(s)) if s.number < m.number => "give",
        _ if replaced => "give_keys",
        _ => "take",
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NextIn {
    base: i64,
    highest: i64,
    /// Always named; null: the server has not said it yet.
    #[serde(deserialize_with = "crate::present")]
    now: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowedIn {
    n: i64,
    last: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginIn {
    #[serde(deserialize_with = "crate::present")]
    mine: Option<Record>,
    #[serde(deserialize_with = "crate::present")]
    server: Option<Record>,
    replaced: bool,
}

pub fn run(op: &str, input: &str) -> Option<Result<Value, String>> {
    let bad = |e: serde_json::Error| format!("bad input: {e}");
    Some(match op {
        "next_number" => serde_json::from_str(input)
            .map_err(bad)
            .and_then(|i: NextIn| next_number(i.base, i.highest, i.now))
            .map(|n| json!(n)),
        "number_allowed" => serde_json::from_str(input)
            .map_err(bad)
            .map(|i: AllowedIn| json!(number_allowed(i.n, i.last))),
        "login_step" => serde_json::from_str(input)
            .map_err(bad)
            .and_then(|i: LoginIn| login_step(i.mine.as_ref(), i.server.as_ref(), i.replaced))
            .map(|step| json!(step)),
        _ => return None,
    })
}
