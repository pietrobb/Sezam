"""R13 d15-sa review 5 B1/B2: the d15-sa lockout through the admin's web page.

The admin's page removes Carol (write) from team folder F, which Bob (read)
also has; the server takes the batch and its records (member.remove,
folder.key K1 -> K2, every K1 envelope withdrawn, Bob's K2 envelope), but the
reply is lost. The server then loses its team log and the phone, an admin
desktop whose copy ends before the removal, puts its copy back. Bob has not
pulled since his grant (d15-sab's m6 at step 3), so he never held K1.

On the base, as for the desktop's lost re-key before lost_rekey_record: the
log kept K1 and Carol, the server's item sat under K2, Bob lost F ('No
authorized team envelope opens this key'), and once handed the admin role
every sync of Bob's raised that CryptoError on the re-key of K1 (x1).

- B1, root: the page signs the desktop's 'rekey' audit record in the same
  atomic batch (buildWebRekeyBatch), so an admin desktop of the account puts
  the lost member.remove and folder.key back (_own_rekey_removal);
- B1, defensive (the put-back fails closed on several inputs): the handover
  seals the folder's current key to the new admin when this vault holds no
  envelope of it for them, and a re-key the admin cannot make (it does not
  open the folder's key) no longer raises out of every push: the folder is
  named as waiting, with the way out (the role to a member who holds the
  key, which hand_over_admin now lets go);
- B2: a new tab revoking again before any desktop put the re-key back
  re-keyed from K1 and left the item on K2 for good; it now seals again the
  copies this account sealed with its own lost successor of the old key;
- review 6 B1: with no labelled audit key on the server (a server from
  before the label, an account made on the web) the page signed no record,
  nothing was put back, and after the handover the item was lost for good:
  the details now go under the account's own root key there;
- review 6 B2: each new guard's own case (the key that seals the details,
  an empty batch, the record's parents, a two-step lost chain, an archive
  opening to another key, the handover to a member without the folder, no
  row of the key, a member's push).
"""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace

import pytest

from sezam import teamlog
from sezam.crypto.aead import parse_envelope
from sezam.models import bytes_to_ulid
from sezam.vault import lost_rekey_record, revocation, team_migration
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_rotation_meets_a_key_the_log_lost import SECRET, _join, _lose_the_log, _reads
from tests.test_review_web import pytestmark  # noqa: F401  (node 24)
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.web_tab import WebTab

LOST = {"method": "POST", "path": "/api/sync", "mode": "after"}


def _state(db):
    return teamlog.replay([{"body": r["body"], "sig": r["sig"]}
                           for r in sorted(db._storage["team_log"], key=lambda r: r["seq"])])


def _types(db) -> list[str]:
    return [json.loads(r["body"])["type"] for r in sorted(db._storage["team_log"], key=lambda r: r["seq"])]


def _removals(db, user_id: str) -> int:
    return sum(1 for r in db._storage["team_log"]
               if json.loads(r["body"])["type"] == "member.remove"
               and json.loads(r["body"])["data"]["user_id"] == user_id)


def _sealed_with(item: dict) -> str:
    """The key an item's meta envelope names (u32be meta length, then the envelope)."""
    payload = item["payload"]
    payload = base64.b64decode(payload) if isinstance(payload, str) else bytes(payload)
    return payload[4 + 3:4 + 29].decode()


def _sync(vault, url) -> dict:
    client = _client(vault, url)
    client.pull()
    return revocation.push_with_queued_revocations(vault, client)


def _web_revocation_lost_with_the_log(server, tmp_path, monkeypatch, *, new_tab_first=False,  # noqa: F811
                                      unlabelled_audit_key=False, with_dan=False):
    """Steps 1-4 of the module docstring; ``new_tab_first``: right after the
    phone put its copy back, the admin opens a new tab and revokes Carol
    again (before any desktop pushed the lost re-key back);
    ``unlabelled_audit_key``: the server holds the account's audit key with
    no scope label, as a server from before the label does (legacy rows
    carry no scope, sync_resync; the label stays empty until a key epoch
    change or a reseed sends the key again); ``with_dan``: a member with no
    folder at all joins too."""
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client = _client(laptop, url)
    folder = _folder(laptop)
    laptop.create_entry(folder, "vpn", SECRET)
    laptop_client.push()
    bob_id, bob = _join(url, laptop_client, tmp_path, monkeypatch, "bob")
    carol_id, carol = _join(url, laptop_client, tmp_path, monkeypatch, "carol")
    dan_id = _join(url, laptop_client, tmp_path, monkeypatch, "dan")[0] if with_dan else None
    if dan_id:
        team_migration.add_member(laptop, laptop_client, dan_id, lambda _fp: True)
    revocation.grant_member(laptop, laptop_client, bob_id, folder, "read", confirm_fingerprint=lambda _fp: True)
    revocation.grant_member(laptop, laptop_client, carol_id, folder, "write", confirm_fingerprint=lambda _fp: True)
    _client(phone, url).pull()
    k1 = teamlog.current_key(_state(db), folder)
    if unlabelled_audit_key:
        audit_keys = [o for o in db._storage["vault_objects"]
                      if o["object_type"] == "dek" and o.get("dek_scope") == "audit"]
        assert audit_keys
        for row in audit_keys:
            row["dek_scope"] = None
    tab = WebTab(url, tmp_path / "a.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        lost = tab.do("revoke", user_id=carol_id, fail=LOST)
        assert lost["failure"]["fired"] and lost["error"]
    finally:
        tab.kill()
    assert _types(db)[-2:] == ["member.remove", "folder.key"]
    k2 = teamlog.current_key(_state(db), folder)
    assert k2 != k1
    _lose_the_log(db)
    phone_client = _client(phone, url)
    phone_client.push()  # its shorter copy goes back
    phone_client.pull()
    assert _state(db).members[carol_id].active and teamlog.current_key(_state(db), folder) == k1
    if new_tab_first:
        tab = WebTab(url, tmp_path / "b.log")
        try:
            assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
            assert tab.do("revoke", user_id=carol_id)["error"] is None
        finally:
            tab.kill()
    for _ in range(2):
        for vault in (phone, laptop):
            _sync(vault, url)
    return SimpleNamespace(url=url, db=db, laptop=laptop, phone=phone, bob=bob, bob_id=bob_id, carol=carol,
                           carol_id=carol_id, dan_id=dan_id, folder=folder, k1=k1, k2=k2)


def _hand_over_to_bob(run) -> None:
    client = _client(run.laptop, run.url)
    client.pull()
    team_migration.hand_over_admin(run.laptop, client, run.bob_id, lambda _fp: True)
    assert teamlog.is_admin(_state(run.db), run.bob_id)


def _bob_syncs(run, rounds: int = 3) -> None:
    for _ in range(rounds):
        _sync(run.bob, run.url)  # raised CryptoError on every round on the base


def _carol_holds_nothing_current(run) -> None:
    team = _state(run.db)
    assert not team.members[run.carol_id].active
    current = {teamlog.current_key(team, folder) for folder in team.folders}
    assert not [o for o in run.db._storage["vault_objects"]
                if o["object_type"] == "envelope" and o.get("target_user_id") == run.carol_id
                and not o.get("is_deleted") and o.get("parent_ref") in current]


def test_the_pages_lost_removal_is_put_back_and_the_new_admin_syncs(server, tmp_path, monkeypatch):  # noqa: F811
    run = _web_revocation_lost_with_the_log(server, tmp_path, monkeypatch)
    _client(run.bob, run.url).pull()
    assert _reads(run.bob, run.folder) == ["ops-pw"]  # CryptoError on the base
    # The page's own signed record names Carol; the phone put back both records.
    client = _client(run.laptop, run.url)
    client.pull()
    assert lost_rekey_record._own_rekey_removal(client, run.k2) == run.carol_id
    team = _state(run.db)
    assert teamlog.current_key(team, run.folder) == run.k2
    assert _removals(run.db, run.carol_id) == 1 and not team.stale.get(run.folder)
    _hand_over_to_bob(run)
    _bob_syncs(run)
    assert _reads(run.bob, run.folder) == ["ops-pw"]
    for vault in (run.laptop, run.phone):
        _sync(vault, run.url)
        assert _client(vault, run.url).dirty_object_count() == 0
    _carol_holds_nothing_current(run)
    assert _removals(run.db, run.carol_id) == 1


def test_an_unlabelled_audit_key_still_gives_the_record_and_the_item_survives_the_handover(
        server, tmp_path, monkeypatch):  # noqa: F811
    """Review 6 B1 (x1, honest server): the server holds the account's audit
    key with no scope label. The page picked its audit key by the label
    alone, signed no record, nothing was put back, and after the handover
    the server's only copy of the item stayed under K2: Bob read [] for good.
    The page now seals the details with the account's own root key."""
    run = _web_revocation_lost_with_the_log(server, tmp_path, monkeypatch, unlabelled_audit_key=True)
    client = _client(run.laptop, run.url)
    client.pull()
    assert lost_rekey_record._own_rekey_removal(client, run.k2) == run.carol_id  # None before
    root = run.laptop.db.fetchone("SELECT id FROM deks WHERE scope = 'root'")["id"]
    details = [bytes(r["encrypted_details"]) for r in run.laptop.db.fetchall(
        "SELECT encrypted_details FROM audit_log WHERE action = 'rekey'")]
    assert [bytes_to_ulid(parse_envelope(d).dek_id) for d in details] == [root]  # the page's, under its root key
    team = _state(run.db)
    assert teamlog.current_key(team, run.folder) == run.k2 and not team.members[run.carol_id].active
    _client(run.bob, run.url).pull()
    assert _reads(run.bob, run.folder) == ["ops-pw"]
    _hand_over_to_bob(run)
    _bob_syncs(run)
    assert _reads(run.bob, run.folder) == ["ops-pw"]  # [] before: the item was lost
    for vault in (run.laptop, run.phone):
        _sync(vault, run.url)
        assert _client(vault, run.url).dirty_object_count() == 0
    _carol_holds_nothing_current(run)
    assert _removals(run.db, run.carol_id) == 1


def test_a_new_tab_revoking_again_keeps_what_the_lost_re_key_sealed(server, tmp_path, monkeypatch):  # noqa: F811
    """B2: the new tab re-keys K1 -> K3 while the server's item is the lost
    page's copy under K2; it is sealed again under K3, so Bob reads it."""
    run = _web_revocation_lost_with_the_log(server, tmp_path, monkeypatch, new_tab_first=True)
    team = _state(run.db)
    k3 = teamlog.current_key(team, run.folder)
    assert k3 not in (run.k1, run.k2) and not team.members[run.carol_id].active
    item = next(o for o in run.db._storage["vault_objects"] if o["object_type"] == "entry")
    assert _sealed_with(item) == k3  # no longer the lost key's copy
    for _ in range(2):
        for vault in (run.phone, run.laptop, run.bob):
            _sync(vault, run.url)
    assert _reads(run.bob, run.folder) == ["ops-pw"]
    assert _reads(run.laptop, run.folder) == ["ops-pw"]
    _carol_holds_nothing_current(run)


def _no_put_back(monkeypatch) -> None:
    """The put-back fails closed (no verified record: one the server withheld,
    a backward clock jump between the key and the record)."""
    monkeypatch.setattr("sezam.vault.sync_push.put_back_lost_own_rekeys", lambda _client: 0)


def test_the_handover_seals_the_key_the_new_admin_lost(server, tmp_path, monkeypatch):  # noqa: F811
    _no_put_back(monkeypatch)
    run = _web_revocation_lost_with_the_log(server, tmp_path, monkeypatch)
    assert _state(run.db).members[run.carol_id].active  # not put back
    laptop_id = run.laptop.db.get_meta("user_id")
    _hand_over_to_bob(run)
    assert [o for o in run.db._storage["vault_objects"]
            if o["object_type"] == "envelope" and o.get("target_user_id") == run.bob_id
            and o.get("parent_ref") == run.k1 and not o.get("is_deleted") and o.get("owner_id") == laptop_id]
    client = _client(run.bob, run.url)
    client.pull()
    assert revocation.revoke_member(run.bob, client, run.carol_id) == 1
    _bob_syncs(run)
    _carol_holds_nothing_current(run)
    assert not _state(run.db).stale.get(run.folder)


def test_a_re_key_the_admin_cannot_make_names_the_way_out_and_blocks_nothing(
        server, tmp_path, monkeypatch):  # noqa: F811
    """A new admin who holds the folder's key only as the former admin's row
    (a handover that sealed nothing, as before this fix): the removal goes,
    the folder waits, every other change of theirs goes out, and the role
    goes back to the former admin, whose push re-keys the folder."""
    _no_put_back(monkeypatch)
    run = _web_revocation_lost_with_the_log(server, tmp_path, monkeypatch, with_dan=True)
    real = run.laptop.seal_handover_envelopes
    monkeypatch.setattr(run.laptop, "seal_handover_envelopes",
                        lambda user, pk, keys: real(user, pk, [k for k in keys if k != run.k1]))
    _hand_over_to_bob(run)
    monkeypatch.setattr(run.laptop, "seal_handover_envelopes", real)
    client = _client(run.bob, run.url)
    client.pull()
    assert run.bob.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (run.k1,))  # the former admin's row
    assert revocation.revoke_member(run.bob, client, run.carol_id) == 0  # RekeyPending (CryptoError) before
    assert not run.bob.opens_key(run.k1) and run.bob.holds_unopenable_key(run.k1)
    assert run.folder in _state(run.db).stale
    assert revocation._stale_removed_members(run.bob) == set()
    own = run.bob.create_node("bob-own")
    run.bob.create_entry(own, "bob-note", SECRET)
    result = _sync(run.bob, run.url)
    assert _client(run.bob, run.url).dirty_object_count() == 0
    laptop_id = run.laptop.db.get_meta("user_id")
    assert result["rekeys_not_here"] == {run.folder: {"dek_id": run.k1, "holders": [laptop_id]}}
    assert any(run.folder in line and "hand-over" in line for _warn, line in revocation.push_report(run.bob, result))
    client = _client(run.bob, run.url)
    client.pull()
    # Review 6 B2: not to a member the log does not let hold the key (Dan
    # has no folder): they could not make the re-key either.
    with pytest.raises(RuntimeError, match="wait for a re-key"):
        team_migration.hand_over_admin(run.bob, client, run.dan_id, lambda _fp: True)
    # Review 6 B2: no row of the key at all is no key this device cannot
    # open (it may still come with a pull): nothing is named, the handover
    # still waits for the re-key.
    row = dict(run.bob.db.fetchone("SELECT * FROM deks WHERE id = ?", (run.k1,)))
    run.bob.db.execute("PRAGMA foreign_keys = OFF")
    with run.bob.db.transaction():
        run.bob.db.execute("DELETE FROM deks WHERE id = ?", (run.k1,))
    assert not run.bob.holds_unopenable_key(run.k1)
    assert revocation.rekeys_this_device_cannot_make(run.bob) == {}
    with pytest.raises(RuntimeError, match="wait for a re-key"):
        team_migration.hand_over_admin(run.bob, client, laptop_id, lambda _fp: True)
    with run.bob.db.transaction():
        run.bob.db.execute(f"INSERT INTO deks ({', '.join(row)}) VALUES ({', '.join('?' for _ in row)})",
                           tuple(row.values()))
    run.bob.db.execute("PRAGMA foreign_keys = ON")
    assert run.bob.holds_unopenable_key(run.k1)
    # The way out: the role back to the member who holds the key.
    team_migration.hand_over_admin(run.bob, client, laptop_id, lambda _fp: True)
    # Review 6 B2: a member is never told to hand over a role it does not
    # hold, though the folder still waits for the former admin's push.
    _client(run.bob, run.url).pull()
    assert run.folder in _state(run.db).stale and run.bob.holds_unopenable_key(run.k1)
    assert revocation.rekeys_this_device_cannot_make(run.bob) == {}
    for _ in range(2):
        for vault in (run.laptop, run.phone, run.bob):
            _sync(vault, run.url)
    team = _state(run.db)
    assert teamlog.is_admin(team, laptop_id) and not team.stale.get(run.folder)
    assert teamlog.current_key(team, run.folder) not in (run.k1, run.k2)
    assert _reads(run.bob, run.folder) == ["ops-pw"]
    _carol_holds_nothing_current(run)
    for vault in (run.laptop, run.phone):  # a member's audit records are the admin's to send
        _sync(vault, run.url)  # the reads above made audit records
        assert _client(vault, run.url).dirty_object_count() == 0
    assert {o["id"] for o in run.db._storage["vault_objects"]} >= {own}


LOST_SUCCESSOR = """(async () => {
    // K2: this account's re-key of K1 whose records the server's log lost.
    const variant = VARIANT;
    state.deks[K2] = new Uint8Array(32).fill(2);
    state.kekDekIds = variant === 'not own' ? [ids.K8] : [ids.K8, K2];
    state.syncObjects[K2] = rec(K2, 'dek', variant === 'other folder' ? ids.OTHER : ids.F1, ids.A, null,
                                { scope: 'folder' });
    state.syncObjects.ARCH2 = rec('ARCH2', 'dek_archive', K2, variant === 'archive by bob' ? ids.B : ids.A, null);
    // Review 6 B2: a second lost re-key K2 -> K3, the server's copy under K3.
    const K3 = '01JD00000000000000000000K3';
    if (variant === 'two lost re-keys') {
        state.deks[K3] = new Uint8Array(32).fill(3);
        state.kekDekIds.push(K3);
        state.syncObjects[K3] = rec(K3, 'dek', ids.F1, ids.A, null, { scope: 'folder' });
        state.syncObjects.ARCH3 = rec('ARCH3', 'dek_archive', K3, ids.A, null);
    }
    state.syncObjects.LOST_OWN = rec('LOST_OWN', 'entry', ids.F1, ids.A, variant === 'two lost re-keys' ? K3 : K2);
    state.syncObjects.LOST_BOB = rec('LOST_BOB', 'entry', ids.F1, ids.B, K2);
    // Dan (no access) made a folder in F1: held back, and what is below it.
    state.syncObjects.SUB = rec('SUB', 'node', ids.F1, ids.D, ids.K1);
    state.syncObjects.LOST_SUB = rec('LOST_SUB', 'entry', 'SUB', ids.A, K2);
    unwrapDEK = (_bytes, _key, id) => {
      if (id === 'ARCH3') return new Uint8Array(32).fill(2);  // K2
      if (id !== 'ARCH2') throw new Error('not an archive under this key');
      return new Uint8Array(32).fill(variant === 'archive opens to another key' ? 7 : 1);  // K1
    };
    const batch = await attempt();
    return batch.objects.filter(o => o.object_type === 'entry').map(o => o.id).sort();
})()"""


def _resealed(variant: str) -> list[str]:
    from tests.test_team_log_web_rekey import _run as _run_rekey, _team
    from tests.team_log_vectors import K

    script = LOST_SUCCESSOR.replace("VARIANT", json.dumps(variant)).replace(
        "(async () => {", "(async () => {\n    const K2 = " + json.dumps(K[2]) + ";", 1)
    return _run_rekey(script, _team())


def test_the_re_key_seals_again_only_this_accounts_copies_under_its_own_lost_successor():
    """B2's rule, unit by unit: the copy this account signed under its own key
    K2, which an archive it signed under K2 proves replaced K1, and that the
    signed key object places in this folder; never a member's copy, nor one
    below a folder the authority check holds back."""
    from tests.team_log_vectors import ITEM

    assert _resealed("as made") == sorted([ITEM, "LOST_OWN"])
    for variant in ("archive by bob", "not own", "other folder"):
        assert _resealed(variant) == [ITEM], variant


def test_the_lost_successor_is_followed_down_the_chain_and_proven_by_the_old_key():
    """Review 6 B2: two re-keys lost with the log (K1 -> K2 -> K3; the
    server's copy under K3) are followed down the chain; an own archive under
    K2 that opens to another key than K1 proves nothing."""
    from tests.team_log_vectors import ITEM

    assert _resealed("two lost re-keys") == sorted([ITEM, "LOST_OWN"])
    assert _resealed("archive opens to another key") == [ITEM]


AUDIT_KEY = """(async () => {
    const variant = VARIANT;
    BLOB_KIND.AUDIT_DETAILS = 99;
    const sealedUnder = [];
    encryptEnvelope = (detail, kind, keyId) => {
        if (kind === 99) sealedUnder.push([keyId, detail.revoked_user]);
        return new Uint8Array(60);
    };
    buildAuditCanonical = () => new Uint8Array(8);
    parseCanonicalAuditRecord = obj => ({ id: obj.id, parent_ids: obj.parents });
    const core = globalThis.SezamSyncCore;
    globalThis.SezamSyncCore = { ...core, call: (op, args) => op === 'audit_payload'
        ? JSON.stringify({ parent_ids: args.parent_ids }) : core.call(op, args) };
    if (variant === 'no folder') {
        delete state.syncObjects.E_C1; delete state.syncObjects.E_C9; delete state.syncObjects.E_C8;
    }
    state.rootDekId = ids.K8;
    state.kekDekIds = variant === 'root not own' ? [] : [ids.K8];
    const AUD = '01JR00000000000000000000AU';
    state.syncObjects[AUD] = rec(AUD, 'dek', variant === 'names a folder' ? ids.OTHER : null, ids.A, null,
        { scope: ['unlabelled', 'root not own'].includes(variant) ? null : 'audit',
          is_deleted: variant === 'deleted' ? 1 : 0 });
    if (variant !== 'not held') state.deks[AUD] = new Uint8Array(32).fill(5);
    if (variant !== 'through an envelope') state.kekDekIds.push(AUD);
    // Earlier records of the account: R2 is R1's child, the one leaf.
    state.syncObjects.R1 = rec('R1', 'audit', null, ids.A, null, { parents: [] });
    state.syncObjects.R2 = rec('R2', 'audit', null, ids.A, null, { parents: ['R1'] });
    const batch = await attempt();
    if (typeof batch === 'string') return batch;
    const records = batch.objects.filter(o => o.object_type === 'audit');
    return { sealedUnder, objects: batch.objects.length,
             parents: records.map(o => JSON.parse(new TextDecoder().decode(o.payload)).parent_ids) };
})()"""


def _audit_key(variant: str, log=None) -> dict:
    from tests.test_team_log_web_rekey import _run as _run_rekey, _team

    return _run_rekey(AUDIT_KEY.replace("VARIANT", json.dumps(variant)), log or _team())


def test_the_pages_re_key_record_is_sealed_with_a_key_of_its_own_account():
    """Review 6 B1/B2: the details go under the labelled audit key when it is
    this KEK's, opened and names no folder; else under the account's own root
    key (a server from before the label, an account made on the web); never
    under a key held through an envelope, a folder's key the server labels
    'audit', a deleted or unopened key. The parents are the leaves."""
    from tests.team_log_vectors import C, K

    aud = "01JR00000000000000000000AU"
    made = _audit_key("labelled")
    assert made["sealedUnder"] == [[aud, C.uid]] and made["parents"] == [["R2"]]
    for variant in ("unlabelled", "through an envelope", "names a folder", "deleted", "not held"):
        result = _audit_key(variant)
        assert result["sealedUnder"] == [[K[8], C.uid]] and result["parents"] == [["R2"]], variant
    # No key of its own: no record (fail closed, as before).
    assert _audit_key("root not own")["sealedUnder"] == []
    # Nothing re-keyed (only the member.remove): no record.
    from tests.team_log_vectors import B, F1, Log

    no_folder = Log().genesis().member(B).member(C).key(F1, 0, K[1], None).access(F1, B, "write")
    assert _audit_key("no folder", no_folder) == {"sealedUnder": [], "objects": 0, "parents": []}
