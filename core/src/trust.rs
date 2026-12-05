//! Whom a device trusts the team log through (§7, review 11 R11-P2-1a).
//!
//! The desktop (team_log_state.py founder_key_lineage/log_trusted), the page
//! (app.js webFounderLineage/webTeamLogTrusted) and the phone
//! (team_log_client.dart teamFounderLineage/localTeamLogTrusted) each walked
//! the log for the founder's keys and judged trust on their own; the phone
//! read the genesis with a raw jsonDecode. One copy here.
//!
//! The founder's lineage: the genesis keys, extended only by a member.keys
//! of the founder (a two-key rotation) while still linked; a member.remove of
//! the founder unlinks, and a member.add relinks only under keys already in
//! the lineage (naming a public key does not prove its owner signed the
//! genesis).
//!
//! A log is trusted when its genesis is the one this device pinned, or with
//! no pin, when this account is the founder under a key of the lineage, or
//! this device confirmed the fingerprint of a key of the founder's lineage.
//! A refused log is never trusted. Call only with a signature-verified
//! replay: a checkpoint is continuity, not authority for a founder the
//! server chose.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::teamlog::canonical::parse_body;
use crate::teamlog::{from_hex, to_hex};

/// The founder's account and the (signing, encryption) keys of its lineage.
pub fn founder_lineage(
    bodies: &[Map<String, Value>],
) -> Result<(String, Vec<(String, String)>), String> {
    let genesis = bodies
        .first()
        .and_then(|b| b.get("data"))
        .and_then(Value::as_object)
        .ok_or("no genesis")?;
    let field = |data: &Map<String, Value>, name: &str| -> Result<String, String> {
        data.get(name)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("genesis without {name}"))
    };
    let founder = field(genesis, "user_id")?;
    let mut known = vec![(
        field(genesis, "signing_pk")?,
        field(genesis, "encryption_pk")?,
    )];
    let mut linked = true;
    for body in bodies {
        let Some(data) = body.get("data").and_then(Value::as_object) else {
            continue;
        };
        if data.get("user_id").and_then(Value::as_str) != Some(founder.as_str()) {
            continue;
        }
        let keys = (
            data.get("signing_pk").and_then(Value::as_str).unwrap_or(""),
            data.get("encryption_pk")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        match body.get("type").and_then(Value::as_str) {
            Some("member.remove") => linked = false,
            Some("member.add") => {
                linked = known.iter().any(|(s, e)| (s.as_str(), e.as_str()) == keys)
            }
            Some("member.keys")
                if linked && !known.iter().any(|(s, e)| (s.as_str(), e.as_str()) == keys) =>
            {
                known.push((keys.0.to_string(), keys.1.to_string()))
            }
            _ => {}
        }
    }
    Ok((founder, known))
}

/// SHA-256(signing_pk || encryption_pk), hex (crypto/keys.py compute_fingerprint).
fn fingerprint(signing_pk: &str, encryption_pk: &str) -> Option<String> {
    let mut hasher = Sha256::new();
    hasher.update(from_hex(signing_pk)?);
    hasher.update(from_hex(encryption_pk)?);
    Some(to_hex(&hasher.finalize()))
}

pub struct Asked<'a> {
    pub genesis_hash: &'a str,
    pub confirmed_genesis: Option<&'a str>,
    pub user_id: &'a str,
    pub signing_pk: Option<&'a str>,
    pub encryption_pk: Option<&'a str>,
    pub confirmed_member_keys: &'a BTreeMap<String, String>,
}

pub fn log_trusted(bodies: &[Map<String, Value>], asked: &Asked) -> Result<bool, String> {
    if bodies.is_empty() {
        return Ok(false);
    }
    if let Some(pinned) = asked.confirmed_genesis {
        return Ok(pinned == asked.genesis_hash);
    }
    let (founder, known) = founder_lineage(bodies)?;
    if let (Some(s), Some(e)) = (asked.signing_pk, asked.encryption_pk) {
        if founder == asked.user_id && known.iter().any(|(ks, ke)| ks == s && ke == e) {
            return Ok(true);
        }
    }
    let Some(confirmed) = asked.confirmed_member_keys.get(&founder) else {
        return Ok(false);
    };
    Ok(known
        .iter()
        .any(|(s, e)| fingerprint(s, e).as_deref() == Some(confirmed.as_str())))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LineageIn {
    /// The verified log's record bodies (canonical JSON strings), in order.
    bodies: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedIn {
    bodies: Vec<String>,
    /// The verified replay's genesis hash.
    genesis_hash: String,
    #[serde(default)]
    confirmed_genesis: Option<String>,
    user_id: String,
    #[serde(default)]
    signing_pk: Option<String>,
    #[serde(default)]
    encryption_pk: Option<String>,
    /// Fingerprints this device confirmed, by account.
    #[serde(default)]
    confirmed_member_keys: BTreeMap<String, String>,
    /// The device refuses this log (a mismatch with what it holds).
    #[serde(default)]
    refused: bool,
}

/// Whose voucher lists vouch for what a retired key of `signer_id` signed
/// (goal #443, review 11 R11-P2-1b): the signer's own under its current
/// key, this account's under its key, and each active admin's under the key
/// the log names, only of a log this device trusts (review c02cc47 R17-L:
/// an unconfirmed founder's log names whatever admins the server chose).
/// A poster without a key has no list that counts. Each (poster, key) once.
pub fn voucher_posters(
    signer: (&str, Option<&str>),
    own: (&str, Option<&str>),
    trusted_team: Option<&crate::teamlog::State>,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut add = |poster: &str, key: &str| {
        if !key.is_empty() && !out.iter().any(|(p, k)| p == poster && k == key) {
            out.push((poster.to_string(), key.to_string()));
        }
    };
    for (poster, key) in [signer, own] {
        if let Some(key) = key {
            add(poster, key);
        }
    }
    if let Some(team) = trusted_team {
        for (id, member) in &team.members {
            if crate::teamlog::rules::is_admin(team, id) {
                add(id, &member.signing_pk);
            }
        }
    }
    out
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PostersIn {
    signer_id: String,
    /// The signer's current signing key, hex (none: its keys did not say).
    #[serde(default)]
    signer_key: Option<String>,
    user_id: String,
    #[serde(default)]
    signing_pk: Option<String>,
    #[serde(default)]
    team: Option<crate::teamlog::State>,
    #[serde(default)]
    team_handle: Option<u64>,
    /// team_log_trusted's answer for that team.
    #[serde(default)]
    trusted: bool,
}

fn parsed(bodies: &[String]) -> Result<Vec<Map<String, Value>>, String> {
    bodies
        .iter()
        .map(|b| parse_body(b, None).map_err(|e| e.to_json().to_string()))
        .collect()
}

pub fn run(op: &str, input: &str) -> Option<Result<Value, String>> {
    let bad = |e: serde_json::Error| format!("bad input: {e}");
    Some(match op {
        "team_log_founder_lineage" => (|| {
            let i: LineageIn = serde_json::from_str(input).map_err(bad)?;
            let (founder, keys) = founder_lineage(&parsed(&i.bodies)?)?;
            Ok(json!({"founder_id": founder, "keys": keys}))
        })(),
        "team_log_trusted" => (|| {
            let i: TrustedIn = serde_json::from_str(input).map_err(bad)?;
            if i.refused {
                return Ok(json!(false));
            }
            let asked = Asked {
                genesis_hash: &i.genesis_hash,
                confirmed_genesis: i.confirmed_genesis.as_deref(),
                user_id: &i.user_id,
                signing_pk: i.signing_pk.as_deref(),
                encryption_pk: i.encryption_pk.as_deref(),
                confirmed_member_keys: &i.confirmed_member_keys,
            };
            Ok(json!(log_trusted(&parsed(&i.bodies)?, &asked)?))
        })(),
        "key_voucher_posters" => (|| {
            let i: PostersIn = serde_json::from_str(input).map_err(bad)?;
            let team = crate::authority::team_of(i.team, i.team_handle)?;
            Ok(json!(voucher_posters(
                (&i.signer_id, i.signer_key.as_deref()),
                (&i.user_id, i.signing_pk.as_deref()),
                team.as_deref().filter(|_| i.trusted),
            )))
        })(),
        _ => return None,
    })
}
