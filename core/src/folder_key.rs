//! Which accounts' keys count for a folder and which key a new item in it is
//! sealed under, outside team folders (review 11 R11-P2-1d). The page made
//! both itself (app.js folderTreeOwner, keyAuthors, nearestFolderDekId) and
//! ranked a folder's keys by the unsigned `scope` label the server serves;
//! the label no longer counts here.
//!
//! * The tree's owner: the account that signed the top-level folder `folder`
//!   lies under (review 1141a20 H5: the account itself when the top's key is
//!   one its own KEK opens; with a team log only a log admin, or the signer
//!   under a personal key of its own, TL7). None when the chain breaks, or,
//!   given the opened folders, when the top did not open here.
//! * A folder's key authors: this account and the tree's owner (#345).
//! * A folder's key: the nearest folder (itself or above) with a key one of
//!   its authors signed, this device holds, no proven re-key retired and no
//!   id from the future dates. Among several, by what is signed only
//!   (review 7c10379 H3, the desktop's _is_folders_own_key): a re-key's
//!   successor, a key sealing a subfolder or a tier 0/1 item of the folder
//!   first; a key only tier-2 items its authors signed name last; then the
//!   later id. Only keys dated in the future: refused (review a159e97 H5).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::Deserialize;
use serde_json::{json, Value};

use crate::authority::Obj;

/// How far a key id may run ahead of the device's clock (ms).
pub const CLOCK_SLACK_MS: u64 = 10 * 60 * 1000;

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A folder this device opened (or holds undecryptable).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    #[serde(default)]
    pub parent_ref: Option<String>,
    /// The key its sealed meta named when it opened.
    #[serde(default)]
    pub dek_id: Option<String>,
    #[serde(default)]
    pub opened: bool,
}

/// An item this device opened: its folder, key and signed tier.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: String,
    #[serde(default)]
    pub parent_ref: Option<String>,
    pub dek_id: String,
    #[serde(default)]
    pub tier: Option<f64>,
}

impl Entry {
    fn tier2(&self) -> bool {
        self.tier == Some(2.0)
    }
}

/// What every question here reads.
pub struct Tree<'a> {
    pub objects: HashMap<&'a str, &'a Obj>,
    pub own_user_id: Option<&'a str>,
    pub own_kek_deks: &'a BTreeSet<String>,
    /// The log's admins; None: this device holds no team log.
    pub log_admins: Option<&'a BTreeSet<String>>,
    /// None: whether the top opened here is not asked.
    pub opened: Option<&'a BTreeMap<String, Node>>,
}

fn parent(p: &Option<String>) -> Option<&str> {
    p.as_deref().filter(|p| !p.is_empty())
}

impl<'a> Tree<'a> {
    pub fn new(
        objects: &'a [Obj],
        own_user_id: Option<&'a str>,
        own_kek_deks: &'a BTreeSet<String>,
        log_admins: Option<&'a BTreeSet<String>>,
        opened: Option<&'a BTreeMap<String, Node>>,
    ) -> Self {
        Tree {
            objects: objects.iter().map(|o| (o.id.as_str(), o)).collect(),
            own_user_id,
            own_kek_deks,
            log_admins,
            opened,
        }
    }

    /// The account owning the tree `node_id` lies in, or None.
    pub fn owner(&self, node_id: Option<&str>) -> Option<String> {
        let mut seen = BTreeSet::new();
        let mut rec = node_id.and_then(|n| self.objects.get(n).copied());
        while let Some(r) = rec {
            if r.object_type != "node" || !seen.insert(r.id.as_str()) {
                break;
            }
            let Some(up) = parent(&r.parent_ref) else {
                return self.top_owner(r);
            };
            rec = self.objects.get(up).copied();
        }
        None
    }

    fn top_owner(&self, top: &Obj) -> Option<String> {
        let opened = match self.opened {
            Some(nodes) => Some(nodes.get(&top.id).filter(|n| n.opened)?),
            None => None,
        };
        let signer = top.signer.clone();
        let dek = opened
            .and_then(|n| n.dek_id.clone())
            .or_else(|| top.dek_id.clone());
        if let (Some(own), Some(d)) = (self.own_user_id, &dek) {
            if self.own_kek_deks.contains(d) {
                return Some(own.to_string());
            }
        }
        if let (Some(admins), Some(s)) = (self.log_admins, &signer) {
            if !admins.contains(s) {
                let personal = dek
                    .as_deref()
                    .and_then(|d| self.objects.get(d))
                    .is_some_and(|k| {
                        k.object_type == "dek"
                            && parent(&k.parent_ref).is_none()
                            && k.signer.as_deref() == Some(s)
                    });
                if !personal {
                    return None;
                }
            }
        }
        signer
    }

    /// The accounts whose keys, envelopes and archives count for `folder`.
    pub fn key_authors(&self, folder: Option<&str>) -> BTreeSet<String> {
        let mut authors: BTreeSet<String> =
            self.own_user_id.map(str::to_string).into_iter().collect();
        authors.extend(self.owner(folder));
        authors
    }
}

/// The millisecond time in a ULID's first ten characters.
pub fn ulid_time_ms(id: &str) -> Option<u64> {
    let head = id.get(..10)?;
    head.bytes().try_fold(0u64, |time, c| {
        let digit = CROCKFORD
            .iter()
            .position(|&d| d == c.to_ascii_uppercase())?;
        Some(time * 32 + digit as u64)
    })
}

pub struct KeyQuestion<'a> {
    pub folder: Option<&'a str>,
    pub nodes: &'a BTreeMap<String, Node>,
    pub entries: &'a [Entry],
    /// Keys this device made and has not sent yet (signed by it).
    pub queued: &'a [Obj],
    pub held: &'a BTreeSet<String>,
    /// Proven re-keys: retired key -> its successor.
    pub successors: &'a BTreeMap<String, String>,
    pub now_ms: u64,
}

/// The nearest folder with keys has only keys dated in the future.
#[derive(Debug, PartialEq, Eq)]
pub struct FromFuture;

/// Ok(None): no folder on the way has a key; Err(FromFuture): the nearest
/// folder's only keys are dated in the future.
pub fn folder_key(tree: &Tree, q: &KeyQuestion) -> Result<Option<String>, FromFuture> {
    let authors = tree.key_authors(q.folder);
    let successor_ids: BTreeSet<&str> = q.successors.values().map(String::as_str).collect();
    let latest = q.now_ms.saturating_add(CLOCK_SLACK_MS);
    let entries: Vec<&Entry> = q.entries.iter().collect();
    let signed_by_author = |id: &str| {
        tree.objects
            .get(id)
            .and_then(|o| o.signer.as_ref())
            .is_some_and(|s| authors.contains(s))
    };
    let seals_folder = |dek: &str, node: &str| {
        q.nodes
            .values()
            .any(|n| n.parent_ref.as_deref() == Some(node) && n.dek_id.as_deref() == Some(dek))
            || entries
                .iter()
                .any(|e| e.parent_ref.as_deref() == Some(node) && e.dek_id == dek && !e.tier2())
    };
    let seals_tier2 = |dek: &str| {
        entries
            .iter()
            .any(|e| e.dek_id == dek && e.tier2() && signed_by_author(&e.id))
    };
    // A re-key's successor is the folder's key, unless the keys it retired
    // are only tier-2 items' (the fact the unsigned label stood for).
    let successor_role = |dek: &str, node: &str| -> u8 {
        let mut tier2 = false;
        let mut seen = BTreeSet::new();
        let mut todo = vec![dek.to_string()];
        while let Some(at) = todo.pop() {
            for (old, _) in q.successors.iter().filter(|(_, new)| **new == at) {
                if !seen.insert(old.clone()) {
                    continue;
                }
                if seals_folder(old, node) {
                    return 2;
                }
                if seals_tier2(old) {
                    tier2 = true;
                } else {
                    todo.push(old.clone());
                }
            }
        }
        if tier2 {
            0
        } else {
            2
        }
    };
    let role = |dek: &str, node: &str| -> u8 {
        if seals_folder(dek, node) {
            2
        } else if successor_ids.contains(dek) {
            successor_role(dek, node)
        } else if seals_tier2(dek) {
            0
        } else {
            1
        }
    };
    let own = tree.own_user_id.map(str::to_string);
    let queued = q
        .queued
        .iter()
        .filter(|o| o.object_type == "dek" && !tree.objects.contains_key(o.id.as_str()))
        .map(|o| (o, &own));
    let keys: Vec<(&Obj, &Option<String>)> = tree
        .objects
        .values()
        .map(|o| (*o, &o.signer))
        .chain(queued)
        .collect();
    let mut visited = BTreeSet::new();
    let mut at = q.folder.map(str::to_string);
    while let Some(node) = at.filter(|n| !n.is_empty() && visited.insert(n.clone())) {
        let folder_keys: Vec<&Obj> = keys
            .iter()
            .filter(|(o, signer)| {
                o.object_type == "dek"
                    && !o.is_deleted
                    && o.parent_ref.as_deref() == Some(node.as_str())
                    && q.held.contains(&o.id)
                    && !q.successors.contains_key(&o.id)
                    && signer.as_ref().is_some_and(|s| authors.contains(s))
            })
            .map(|(o, _)| *o)
            .collect();
        let mut usable: Vec<&Obj> = folder_keys
            .iter()
            .copied()
            .filter(|o| ulid_time_ms(&o.id).is_some_and(|t| t <= latest))
            .collect();
        if usable.is_empty() && !folder_keys.is_empty() {
            return Err(FromFuture);
        }
        if !usable.is_empty() {
            let several = usable.len() > 1;
            usable.sort_by_cached_key(|o| {
                (if several { role(&o.id, &node) } else { 2 }, o.id.clone())
            });
            return Ok(usable.last().map(|o| o.id.clone()));
        }
        at = q.nodes.get(&node).and_then(|n| n.parent_ref.clone());
    }
    Ok(None)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorsIn {
    objects: Vec<Obj>,
    #[serde(default)]
    own_user_id: Option<String>,
    #[serde(default)]
    own_kek_deks: BTreeSet<String>,
    #[serde(default)]
    log_admins: Option<BTreeSet<String>>,
    #[serde(default)]
    nodes: Option<BTreeMap<String, Node>>,
    folders: Vec<Option<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyIn {
    objects: Vec<Obj>,
    #[serde(default)]
    own_user_id: Option<String>,
    #[serde(default)]
    own_kek_deks: BTreeSet<String>,
    #[serde(default)]
    log_admins: Option<BTreeSet<String>>,
    #[serde(default)]
    nodes: BTreeMap<String, Node>,
    #[serde(default)]
    folder: Option<String>,
    #[serde(default)]
    entries: Vec<Entry>,
    #[serde(default)]
    queued: Vec<Obj>,
    #[serde(default)]
    held: BTreeSet<String>,
    #[serde(default)]
    successors: BTreeMap<String, String>,
    now_ms: u64,
}

fn read_heads(objects: &mut [Obj]) -> Result<(), String> {
    objects.iter_mut().try_for_each(Obj::read_head)
}

/// The `folder_key*` operations; None: not one of them.
pub fn run(op: &str, input: &str) -> Option<Result<Value, String>> {
    let bad = |e: serde_json::Error| format!("bad input: {e}");
    Some(match op {
        "folder_key_authors" => (|| {
            let mut i: AuthorsIn = serde_json::from_str(input).map_err(bad)?;
            read_heads(&mut i.objects)?;
            let tree = Tree::new(
                &i.objects,
                i.own_user_id.as_deref(),
                &i.own_kek_deks,
                i.log_admins.as_ref(),
                i.nodes.as_ref(),
            );
            Ok(json!(i
                .folders
                .iter()
                .map(|f| tree.key_authors(f.as_deref()))
                .collect::<Vec<_>>()))
        })(),
        "folder_key" => (|| {
            let mut i: KeyIn = serde_json::from_str(input).map_err(bad)?;
            read_heads(&mut i.objects)?;
            read_heads(&mut i.queued)?;
            let tree = Tree::new(
                &i.objects,
                i.own_user_id.as_deref(),
                &i.own_kek_deks,
                i.log_admins.as_ref(),
                Some(&i.nodes),
            );
            let q = KeyQuestion {
                folder: i.folder.as_deref(),
                nodes: &i.nodes,
                entries: &i.entries,
                queued: &i.queued,
                held: &i.held,
                successors: &i.successors,
                now_ms: i.now_ms,
            };
            Ok(match folder_key(&tree, &q) {
                Ok(key) => json!({ "key": key, "from_future": false }),
                Err(FromFuture) => json!({ "key": null, "from_future": true }),
            })
        })(),
        _ => return None,
    })
}
