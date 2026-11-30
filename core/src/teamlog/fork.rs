//! A server log that forks from the device's copy (review 18c300f R16-H1,
//! tests/vectors/team_log_fork.json) and the parts a restore is uploaded in
//! (tests/vectors/team_log_restore_parts.json).

use std::collections::BTreeSet;

use serde_json::{json, Map, Value};

use super::canonical::{canonical, parse_body};
use super::replay::record_hash;
use super::{LogError, LogResult};

fn field<'a>(body: &'a Map<String, Value>, name: &str) -> &'a str {
    body.get(name).and_then(Value::as_str).unwrap_or("")
}

fn data_field<'a>(body: &'a Map<String, Value>, name: &str) -> &'a str {
    body.get("data")
        .and_then(|d| d.get(name))
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// The change a record made, as a device makes it again on another head: a
/// folder.key's generation and a member.keys' proof are bound to the head.
pub fn change_key(body: &Map<String, Value>) -> LogResult<String> {
    let data: Map<String, Value> = body
        .get("data")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(k, _)| *k != "gen" && *k != "new_key_sig")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    canonical(&json!({"type": body.get("type"), "data": data}), None)
}

struct Rec {
    hash: String,
    body: Map<String, Value>,
    key: String,
}

fn parse(records: &[Value]) -> LogResult<Vec<Rec>> {
    records
        .iter()
        .map(|r| {
            let text = r
                .get("body")
                .and_then(Value::as_str)
                .ok_or_else(|| LogError::new("bad_encoding", None, "body is not a string"))?;
            let sig = r.get("sig").and_then(Value::as_str).unwrap_or("");
            let body = parse_body(text, None)?;
            Ok(Rec {
                hash: record_hash(text, sig),
                key: change_key(&body)?,
                body,
            })
        })
        .collect()
}

/// What [`fork_refusal`] decides: `refusal` (Some reason) or the seqs of
/// this account's lost changes to make again (`missing`). `confirm`: with a
/// refusal, the records of this account on the server's side (hash, seq,
/// type, data) that alone stand in the way - a role change or a member added
/// that this device did not lose. Another device of the account made them
/// on the server's side (a server restored from a backup, review f474fc4
/// R18-H1) or the server kept one the account saw refused (R16-H1): only the
/// user tells, and once the user confirms them the fork is followed.
#[derive(Debug, Default)]
pub struct Fork {
    pub refusal: Option<String>,
    pub missing: Vec<i64>,
    pub confirm: Vec<Value>,
}

/// Whether a device follows a server log that forks from its copy. `lost`:
/// the device's records from the fork on; `theirs`: the server's. Refused
/// when the server's side holds a record of this account the device
/// withdrew, a role change or member added by this account that was not
/// lost here and the user did not confirm (`confirmed`: record hashes), or a
/// key change of this account not lost here that names keys this device
/// does not hold. Else the seqs of this account's lost changes that are not
/// on the server's side, for the device to make again.
pub fn fork_refusal(
    lost: &[Value],
    theirs: &[Value],
    user_id: Option<&str>,
    held_keys: Option<(&str, &str)>,
    withdrawn: &BTreeSet<String>,
    confirmed: &BTreeSet<String>,
) -> LogResult<Fork> {
    let lost = parse(lost)?;
    let theirs = parse(theirs)?;
    let refuse = |why: String| {
        Ok(Fork {
            refusal: Some(why),
            ..Fork::default()
        })
    };
    let was: BTreeSet<&str> = lost.iter().map(|r| r.key.as_str()).collect();
    let mine = |body: &Map<String, Value>| user_id.is_some_and(|u| field(body, "author") == u);
    let seq_of = |body: &Map<String, Value>| body.get("seq").and_then(Value::as_i64).unwrap_or(-1);

    // The first reason found is the one named; a withdrawn record or keys
    // this device does not hold refuse with nothing to confirm.
    let mut first: Option<String> = None;
    let mut confirm = Vec::new();
    for rec in &theirs {
        if !mine(&rec.body) {
            continue;
        }
        let seq = seq_of(&rec.body);
        if withdrawn.contains(&rec.hash) {
            return refuse(
                first.unwrap_or(format!("its record {seq} is one this device withdrew")),
            );
        }
        let kind = field(&rec.body, "type");
        let new_here = !was.contains(rec.key.as_str());
        let unconfirmed = new_here && !confirmed.contains(&rec.hash);
        let why = match kind {
            "member.role" if unconfirmed => "changes a role this device did not lose",
            "member.add" if unconfirmed => "adds a member this device did not lose",
            _ => "",
        };
        if !why.is_empty() {
            first.get_or_insert(format!("its record {seq} {why}"));
            confirm.push(json!({
                "hash": rec.hash,
                "seq": seq,
                "type": kind,
                "data": rec.body.get("data").cloned().unwrap_or(Value::Null),
            }));
            continue;
        }
        if kind == "member.keys"
            && new_here
            && held_keys
                != Some((
                    data_field(&rec.body, "signing_pk"),
                    data_field(&rec.body, "encryption_pk"),
                ))
        {
            return refuse(first.unwrap_or(format!(
                "its record {seq} names keys this device does not hold"
            )));
        }
    }
    let rest = fork_rest(&lost, &theirs, user_id, held_keys, mine, seq_of);
    match (first, rest) {
        (Some(why), Ok(_)) => Ok(Fork {
            refusal: Some(why),
            missing: Vec::new(),
            confirm,
        }),
        (Some(why), Err(_)) | (None, Err(why)) => refuse(why),
        (None, Ok(missing)) => Ok(Fork {
            missing,
            ..Fork::default()
        }),
    }
}

/// The rest of [`fork_refusal`] once the server's records of this account
/// pass: a lost readmit whole or not at all, every lost change of another
/// account on the server's side. Ok: this account's lost changes to make again.
fn fork_rest(
    lost: &[Rec],
    theirs: &[Rec],
    user_id: Option<&str>,
    held_keys: Option<(&str, &str)>,
    mine: impl Fn(&Map<String, Value>) -> bool,
    seq_of: impl Fn(&Map<String, Value>) -> i64,
) -> Result<Vec<i64>, String> {
    let made: BTreeSet<&str> = theirs.iter().map(|r| r.key.as_str()).collect();
    for pair in lost.windows(2) {
        // A readmit (member.remove + member.add of one member, one append)
        // is on the server's side whole or not at all.
        let (first, second) = (&pair[0], &pair[1]);
        if field(&first.body, "type") == "member.remove"
            && field(&second.body, "type") == "member.add"
            && data_field(&first.body, "user_id") == data_field(&second.body, "user_id")
            && made.contains(first.key.as_str()) != made.contains(second.key.as_str())
        {
            return Err(format!(
                "it holds one half of the readmit at record {}",
                seq_of(&first.body)
            ));
        }
    }
    // R16-Z SM21: a stale device of this account put the lost log back with
    // one link onto the keys this device holds; the rotations lost here in
    // between are moot.
    let own_rotation = |body: &Map<String, Value>| {
        field(body, "type") == "member.keys"
            && mine(body)
            && user_id.is_some_and(|u| data_field(body, "user_id") == u)
    };
    let on_held = theirs
        .iter()
        .rev()
        .find(|r| own_rotation(&r.body))
        .is_some_and(|r| {
            held_keys
                == Some((
                    data_field(&r.body, "signing_pk"),
                    data_field(&r.body, "encryption_pk"),
                ))
        });
    let mut missing = Vec::new();
    for rec in lost {
        if made.contains(rec.key.as_str()) || (on_held && own_rotation(&rec.body)) {
            continue;
        }
        if !mine(&rec.body) {
            return Err(format!(
                "record {} this device saw is not on the server's side (it follows once its author makes that change again)",
                seq_of(&rec.body)
            ));
        }
        missing.push(seq_of(&rec.body));
    }
    Ok(missing)
}

/// The hashes of this account's records in `lost` a device goes on without
/// when it follows a fork: it withdraws them (review 18c300f finding 505).
pub fn fork_abandoned(lost: &[Value], user_id: Option<&str>) -> LogResult<Vec<String>> {
    let Some(user_id) = user_id else {
        return Ok(Vec::new());
    };
    Ok(parse(lost)?
        .into_iter()
        .filter(|r| field(&r.body, "author") == user_id)
        .map(|r| r.hash)
        .collect())
}

/// Where the member.remove `bodies[index]` is undone by its author's
/// member.add of the same account in the same run of that author's records.
pub fn readmitted(bodies: &[Map<String, Value>], index: usize) -> Option<usize> {
    let body = bodies.get(index)?;
    if field(body, "type") != "member.remove" {
        return None;
    }
    for (later, other) in bodies.iter().enumerate().skip(index + 1) {
        if field(other, "author") != field(body, "author") {
            return None;
        }
        if field(other, "type") == "member.add"
            && data_field(other, "user_id") == data_field(body, "user_id")
        {
            return Some(later);
        }
    }
    None
}

/// Review c02cc47 R17-L: the end (exclusive) of a restore upload part from
/// `start`, at most `limit` records, not inside a readmit (split, the
/// server took the removal alone). A readmit longer than `limit` is split
/// anyway.
pub fn restore_part_end(bodies: &[Map<String, Value>], start: usize, limit: usize) -> usize {
    let end = (start + limit).min(bodies.len());
    if end == bodies.len() {
        return end;
    }
    for index in start..end {
        if readmitted(bodies, index).is_some_and(|undone| undone >= end) {
            return if index > start { index } else { end };
        }
    }
    end
}
