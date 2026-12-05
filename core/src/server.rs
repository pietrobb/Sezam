//! The server's decisions around the log and personal trees (review 11
//! R11-P2-1c). server/app/team_log.py (_own_rotations, _after, the linked
//! check of _refuse_restored_keys, _uploader_team_admin) and
//! server/app/personal_tree.py (tree_owner) made them in Python; the server
//! now only reads its tables and asks here.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::teamlog::rules::is_admin;
use crate::teamlog::State;

/// A member's (signing, encryption) keys, hex.
pub type Keys = (String, String);

/// The member as the log the upload continues names it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeforeMember {
    pub signing_pk: String,
    pub encryption_pk: String,
    /// Active and admin there.
    pub admin: bool,
}

/// The users row of the member the restored log names.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub active: bool,
    #[serde(default)]
    pub signing_pk: Option<String>,
    #[serde(default)]
    pub encryption_pk: Option<String>,
}

fn keys_of(data: &Map<String, Value>) -> Keys {
    let field = |n: &str| {
        data.get(n)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    (field("signing_pk"), field("encryption_pk"))
}

/// Every key pair the upload gives `member_id`, and its own rotations old ->
/// new from the server's head on (team_log.py _own_rotations: a member.keys
/// is signed by the old key and proven by the new one; a genesis or
/// member.add starts the member over; the keys of a membership it left
/// count only where it was admin, or when the upload ends with it gone).
pub fn own_rotations(
    before: Option<&BeforeMember>,
    bodies: &[Map<String, Value>],
    step_admin: &[bool],
    member_id: &str,
) -> (BTreeSet<Keys>, HashMap<Option<Keys>, Keys>) {
    let mut current: Option<Keys> = before.map(|m| (m.signing_pk.clone(), m.encryption_pk.clone()));
    let mut admin = before.is_some_and(|m| m.admin);
    let mut keys: BTreeSet<Keys> = BTreeSet::new();
    let mut rotated: HashMap<Option<Keys>, Keys> = HashMap::new();
    let mut left: (BTreeSet<Keys>, HashMap<Option<Keys>, Keys>, bool) =
        (BTreeSet::new(), HashMap::new(), false);
    for (body, step) in bodies.iter().zip(step_admin) {
        let Some(data) = body.get("data").and_then(Value::as_object) else {
            continue;
        };
        if data.get("user_id").and_then(Value::as_str) != Some(member_id) {
            continue;
        }
        admin = admin || *step;
        match body.get("type").and_then(Value::as_str) {
            Some("member.remove") => {
                left.0.extend(std::mem::take(&mut keys));
                left.1.extend(std::mem::take(&mut rotated));
                left.2 = admin || left.2;
                admin = false;
                continue;
            }
            Some("genesis" | "member.add") => current = Some(keys_of(data)),
            Some("member.keys") => {
                let new = keys_of(data);
                rotated.insert(current.take(), new.clone());
                current = Some(new);
            }
            _ => continue,
        }
        keys.extend(current.clone());
    }
    if left.2 || keys.is_empty() {
        keys.extend(left.0);
    }
    left.1.extend(rotated);
    (keys, left.1)
}

/// The keys `start` rotated to, in order, each once (a cycle ends the walk).
pub fn after(rotated: &HashMap<Option<Keys>, Keys>, start: &Keys) -> Vec<Keys> {
    let mut chain = Vec::new();
    let mut seen: BTreeSet<Keys> = BTreeSet::from([start.clone()]);
    let mut at = start.clone();
    while let Some(next) = rotated.get(&Some(at.clone())) {
        if seen.contains(next) {
            break;
        }
        seen.insert(next.clone());
        chain.push(next.clone());
        at = next.clone();
    }
    chain
}

/// INV-2 for one member a restored log names (team_log.py
/// _refuse_restored_keys): None, or "keys" (keys the account does not sign
/// in with and no rotation of its own links to it) or "admin_only" (a
/// rotation the server lost, put back by someone not the team admin).
/// `account` None: no such account (the backup is older; POST /auth/rejoin).
pub struct RestoredKeys<'a> {
    pub member_id: &'a str,
    pub before: Option<&'a BeforeMember>,
    pub bodies: &'a [Map<String, Value>],
    pub step_admin: &'a [bool],
    pub account: Option<&'a Account>,
    pub current_keys: &'a Keys,
    pub current_active: bool,
    pub locked: bool,
    pub uploader_team_admin: bool,
}

pub fn restored_keys_refusal(r: &RestoredKeys) -> Option<&'static str> {
    let account = r.account?;
    if r.locked && r.current_active && !account.active {
        return Some("keys");
    }
    let (keys, rotated) = own_rotations(r.before, r.bodies, r.step_admin, r.member_id);
    let (Some(s), Some(e)) = (&account.signing_pk, &account.encryption_pk) else {
        return Some("keys");
    };
    let account = (s.clone(), e.clone());
    let later = after(&rotated, &account);
    let mut ends: BTreeSet<Keys> = later.iter().cloned().collect();
    ends.insert(account.clone());
    let linked = |k: &Keys| ends.contains(k) || after(&rotated, k).contains(&account);
    if !keys.iter().all(linked) || !ends.contains(r.current_keys) {
        return Some("keys");
    }
    if !later.is_empty() && !r.uploader_team_admin {
        return Some("admin_only");
    }
    None
}

/// The uploader of a restore is the team admin here (team_log.py
/// _uploader_team_admin, review c78fd19 #2, INV-1): an active account, the
/// admin by the log this server holds (by the users row only when no log
/// names anyone) or by the restored log.
pub fn uploader_team_admin(
    uploader: Option<(bool, bool)>,
    user_id: &str,
    before: Option<&State>,
    current: &State,
) -> bool {
    let Some((active, cached_admin)) = uploader else {
        return false;
    };
    let held = before.filter(|b| !b.members.is_empty()).unwrap_or(current);
    let by_held = if held.members.is_empty() {
        cached_admin
    } else {
        is_admin(held, user_id)
    };
    active && (by_held || is_admin(current, user_id))
}

/// The folders a walk may pass (personal_tree.py _MAX_DEPTH).
pub const MAX_DEPTH: usize = 64;

/// A live folder row: (owner_id, parent_ref).
pub type NodeRow = (String, Option<String>);

/// The account whose personal tree holds `node_id` (the node included):
/// the owner of its top-level folder when that account is not and never
/// was the admin (personal_tree.py tree_owner, TL7). A missing folder, a
/// cycle or more than MAX_DEPTH folders: none.
pub fn tree_owner(
    node_id: Option<&str>,
    nodes: &BTreeMap<String, Option<NodeRow>>,
    ever_admin: &BTreeMap<String, bool>,
) -> Option<String> {
    let mut current = node_id?.to_string();
    let mut seen = BTreeSet::new();
    for _ in 0..MAX_DEPTH {
        if !seen.insert(current.clone()) {
            return None;
        }
        let (owner, parent) = nodes.get(&current)?.as_ref()?;
        match parent {
            None => {
                // An owner nobody asked about counts as an admin: no personal root.
                let admin = ever_admin.get(owner).copied().unwrap_or(true);
                return (!admin).then(|| owner.clone());
            }
            Some(p) => current = p.clone(),
        }
    }
    None
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoredKeysIn {
    member_id: String,
    #[serde(default)]
    before: Option<BeforeMember>,
    /// The upload's parsed record bodies, in order.
    bodies: Vec<Map<String, Value>>,
    /// Per record: signed by an admin of the log before it.
    step_admin: Vec<bool>,
    #[serde(default)]
    account: Option<Account>,
    current_keys: Keys,
    current_active: bool,
    locked: bool,
    uploader_team_admin: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Uploader {
    active: bool,
    cached_admin: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploaderIn {
    #[serde(default)]
    uploader: Option<Uploader>,
    user_id: String,
    #[serde(default)]
    before: Option<State>,
    #[serde(default)]
    before_handle: Option<u64>,
    #[serde(default)]
    current: Option<State>,
    #[serde(default)]
    current_handle: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TreeOwnerIn {
    #[serde(default)]
    node_id: Option<String>,
    /// Each folder read: its row, or None (no live folder).
    nodes: BTreeMap<String, Option<NodeRow>>,
    /// Whether each top-level owner read is or ever was the admin.
    #[serde(default)]
    ever_admin: BTreeMap<String, bool>,
}

/// The `server_*` operations; None: not one of them.
pub fn run(op: &str, input: &str) -> Option<Result<Value, String>> {
    let bad = |e: serde_json::Error| format!("bad input: {e}");
    Some(match op {
        "server_restored_keys_refusal" => (|| {
            let i: RestoredKeysIn = serde_json::from_str(input).map_err(bad)?;
            if i.step_admin.len() != i.bodies.len() {
                return Err("one step_admin per body".to_string());
            }
            Ok(json!(restored_keys_refusal(&RestoredKeys {
                member_id: &i.member_id,
                before: i.before.as_ref(),
                bodies: &i.bodies,
                step_admin: &i.step_admin,
                account: i.account.as_ref(),
                current_keys: &i.current_keys,
                current_active: i.current_active,
                locked: i.locked,
                uploader_team_admin: i.uploader_team_admin,
            })))
        })(),
        "server_uploader_team_admin" => (|| {
            let i: UploaderIn = serde_json::from_str(input).map_err(bad)?;
            let before = crate::authority::team_of(i.before, i.before_handle)?;
            let current = crate::authority::team_of(i.current, i.current_handle)?
                .ok_or("current or current_handle needed")?;
            Ok(json!(uploader_team_admin(
                i.uploader.map(|u| (u.active, u.cached_admin)),
                &i.user_id,
                before.as_deref(),
                &current,
            )))
        })(),
        "server_tree_owner" => (|| {
            let i: TreeOwnerIn = serde_json::from_str(input).map_err(bad)?;
            Ok(json!(tree_owner(
                i.node_id.as_deref(),
                &i.nodes,
                &i.ever_admin
            )))
        })(),
        _ => return None,
    })
}
