"""R13 rekey-net (D5 item 3): a removal always completes, whatever one item does.

Red on 298a1b4, each on a real server; every one stopped the removal for good:

- no lie at all: Alice moves her own item from Fin into her private folder;
  the laptop that held it refuses her copy and its re-key never lands;
- a writer's item that names Fin's key and does not open, that nests too deep
  to be read, that is sealed with two keys, that is at the last version the
  server takes, or that is over its size once it is sealed again.

The re-key goes out with the new keys and the log's record; what it cannot
take stays on its old key and is named. A key this device does not hold, and
a lost race, are what they were: the first stops the re-key, the second is
rebased.
"""

from __future__ import annotations

import hashlib
import json

import pytest
from nacl.exceptions import CryptoError

from sezam import cli, key_vouchers, teamlog
from sezam.crypto.aead import BlobKind, encrypt
from sezam.models import ulid_to_bytes
from sezam.vault import pending_states, revocation, trash
from sezam.vault.sync_client import SyncClient
from sezam.vault.sync_common import _RekeyBatchConflict
from sezam.vault.team_log_state import local_team_state
from server.app import personal_tree
from tests.test_integration_client_server import (  # noqa: F401  (server: fixture)
    PASSWORD, _client, _logged_member, _share_with_logged_member, _vault, server,
)
from tests.test_r13_d15_sa_web_lost_rekey import _no_put_back, _sealed_with, _sync, _web_revocation_lost_with_the_log
from tests.test_r13_d15_sa_web_lost_rekey import _state as teamlog_of
from tests.test_r13_web_rebase_over_a_forged_move import _key_of
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)
from tests.web_tab import WebTab

LAST = 2**31 - 1
NAME = b'{"name": "n"}'
FIELDS = b'{"fields": [{"key": "password", "value": "b", "sensitive": true}]}'


def stay_lines(db):
    from sezam.vault.rekey_net import stay_lines as lines  # not on 298a1b4

    return lines(db)


def _pw(value):
    return [{"key": "password", "value": value, "sensitive": True}]


def _team(url, tmp_path):
    """Fin with x: Alice writes, Bob and Carol read."""
    laptop = _vault(tmp_path / "laptop", "admin")
    t = {"laptop": laptop, "fin": laptop.create_node("Fin")}
    cli._server_connect_flow(url, laptop, PASSWORD)
    for name in ("alice", "bob", "carol"):
        t[f"{name}_id"], t[name] = _logged_member(url, tmp_path, laptop, name, keep=True)
    for name, level in (("alice", "write"), ("bob", "read"), ("carol", "read")):
        _share_with_logged_member(url, laptop, t[f"{name}_id"], t["fin"], level)
    t["x"] = laptop.create_entry(t["fin"], "x", _pw("v1"))
    assert _client(laptop, url).push()["conflicts"] == []
    for member in ("alice", "bob", "carol"):
        _client(t[member], url).pull()
    return t


def _page(url, tmp_path):
    tab = WebTab(url, tmp_path / "tab.log")
    answer = tab.do("login", username="admin", password=PASSWORD)
    assert answer["error"] is None, answer
    return tab


def _plant(db, t, item, blobs, version=5, parent=None):
    """The server's copy of ``item``, signed by Alice, who may write there."""
    payload = blobs[0] if len(blobs) == 1 else len(blobs[0]).to_bytes(4, "big") + blobs[0] + blobs[1]
    row, digest = _server_object(db, item), hashlib.sha256(payload).hexdigest()
    parent = parent or row["parent_ref"]
    signature = t["alice"].keypair.to_nacl_signing_key().sign(key_vouchers.signed_message(
        item, row["object_type"], parent, None, 0, version, digest)).signature
    counter = db._storage["commit_counter"][0]
    row.update(payload=payload, payload_hash=digest, version=version, parent_ref=parent, is_deleted=0,
               signature_user_id=t["alice_id"], commit_seq=counter["next_seq"],
               client_signature=(signature if isinstance(row["client_signature"], (bytes, bytearray))
                                 else signature.hex()))
    counter["next_seq"] += 1


def _seal(vault, key_id, item, version, plain, kind, *, raw=None, pad=True):
    raw = raw or bytes(vault.dek_mgr.unlock_dek(key_id))
    return encrypt(plain, raw, ulid_to_bytes(key_id), ulid_to_bytes(item), version=version, blob_kind=kind,
                   enable_padding=pad)


def _bad_item(db, url, t, what):
    """Alice's new item y in Fin, and what she makes of it."""
    alice = t["alice"]
    if what.startswith("the shared"):
        y = t["fin"]
    elif what.startswith("title"):
        y = alice.create_node("y", parent_id=t["fin"])
    else:
        y = alice.create_entry(t["fin"], "y", _pw("a"))
    _client(alice, url).push()
    fin, deep = _key_of(alice, t["fin"]), b"[" * 100_000 + b"]" * 100_000
    wrong, version = b"\x07" * 32, LAST if what.endswith("last version") else 5
    if what.endswith("title does not open"):
        blobs = [_seal(alice, fin, y, version, NAME, BlobKind.NODE_META, raw=wrong)]
    elif what == "title at the last version":
        blobs = [_seal(alice, fin, y, version, NAME, BlobKind.NODE_META)]
    else:
        data, key, raw, pad = FIELDS, fin, None, True
        if what == "does not open":
            raw = wrong
        elif what == "nests too deep":
            data = b'{"fields": [{"key": "k", "value": ' + deep + b"}]}"
        elif what == "two keys":
            key = _key_of(alice, alice.create_personal_folder("Hers"))
        elif what == "too large sealed again":
            data, pad = b"\0\0" + FIELDS[:-1] + b', "x": "' + b"a" * (1024 * 1024 - 1000) + b'"}', False
        else:
            assert what == "at the last version"
        blobs = [_seal(alice, fin, y, version, NAME, BlobKind.ENTRY_META),
                 _seal(alice, key, y, version, data, BlobKind.ENTRY_DATA, raw=raw, pad=pad)]
    _plant(db, t, y, blobs, version)
    return y


def _remove(t, url, name, old):
    """The laptop removes ``name``: the log and Fin's key say so at once."""
    client = _client(t["laptop"], url)
    revocation.revoke_member(t["laptop"], client, t[f"{name}_id"])
    log = local_team_state(t["laptop"].db)
    assert not log.members[t[f"{name}_id"]].active
    new = teamlog.current_key(log, t["fin"])
    assert new != old
    assert not pending_states.rekey_batch(t["laptop"].db)
    return new


def _password(vault, item):
    return vault.read_entry(item)["fields"][0]["value"]


STOPPERS = ["does not open", "nests too deep", "two keys", "at the last version", "too large sealed again",
            "title does not open", "title at the last version", "the shared folder's title does not open"]


@pytest.mark.parametrize("what", STOPPERS)
def test_no_item_stops_a_removal_on_the_desktop(server, tmp_path, what):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    y = _bad_item(db, url, t, what)
    old = _key_of(t["laptop"], t["fin"])
    _client(t["laptop"], url).pull()
    new = _remove(t, url, "carol", old)
    _client(t["bob"], url).pull()
    assert _password(t["bob"], t["x"]) == "v1"
    # Named, with what to do; the deep one is sealed again as it is.
    named = [line for line in stay_lines(t["laptop"].db) if y in line]
    # Two keys: no pull takes such an item (misplaced.one_key_payload), so there is nothing to name.
    assert len(named) == (what not in ("nests too deep", "two keys")), named
    result = revocation.push_with_queued_revocations(t["laptop"], _client(t["laptop"], url))
    assert [line for _w, line in revocation.push_report(t["laptop"], result) if y in line] == [
        f"Warning: {line}" for line in named]
    assert [s.summary for s in pending_states.pending_states(t["laptop"]) if s.key == "items_on_an_old_key"] == named
    assert result["conflicts"] == []
    # The next removal too, and the author's.
    new = _remove(t, url, "bob", new)
    _remove(t, url, "alice", new)
    assert _password(t["laptop"], t["x"]) == "v1"


def test_a_shared_folder_whose_name_does_not_open_is_renamed(server, tmp_path):  # noqa: F811
    """The way out the admin is told: with the name goes the folder's old key,
    and a member who joins in after it reads the folder again."""
    url, db = server
    t = _team(url, tmp_path)
    fin = _bad_item(db, url, t, "the shared folder's title does not open")
    laptop, client = t["laptop"], _client(t["laptop"], url)
    client.pull()
    _remove(t, url, "carol", _key_of(laptop, fin))
    assert client.push()["conflicts"] == []
    assert any(fin in line and "rename the folder" in line for line in stay_lines(laptop.db))
    laptop.rename_node(fin, "Fin again")
    assert client.push()["conflicts"] == [] and stay_lines(laptop.db) == []
    z = laptop.create_entry(fin, "z", _pw("new"))
    assert client.push()["conflicts"] == []
    _sync(t["bob"], url)
    assert _password(t["bob"], z) == "new" and _password(t["bob"], t["x"]) == "v1"


def test_a_folder_whose_name_does_not_open_can_be_named_before_any_removal(server, tmp_path):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    fin = _bad_item(db, url, t, "the shared folder's title does not open")
    client = _client(t["laptop"], url)
    client.pull()
    with pytest.raises((CryptoError, ValueError)):
        t["laptop"].read_node(fin)
    t["laptop"].rename_node(fin, "Fin again")
    assert client.push()["conflicts"] == []
    assert t["laptop"].read_node(fin)["name"] == "Fin again"


def test_an_item_its_writer_took_home_stops_no_removal(server, tmp_path):  # noqa: F811
    """Nobody lies: only the calls every client makes."""
    url, db = server
    t = _team(url, tmp_path)
    laptop, alice, client = t["laptop"], t["alice"], _client(t["laptop"], url)
    old, home = _key_of(laptop, t["fin"]), alice.create_personal_folder("Hers alone")
    y = alice.create_entry(t["fin"], "y", _pw("hers"))
    _client(alice, url).push()
    client.pull()
    alice.move_entry(y, home)
    _client(alice, url).push()
    assert _server_object(db, y)["parent_ref"] == home

    new = _remove(t, url, "carol", old)
    waits = [s for s in pending_states.pending_states(laptop) if y in s.summary]
    assert [s.key for s in waits] == ["writes_refused"] and "--full-resync" in waits[0].resolve
    assert _password(laptop, t["x"]) == "v1"
    _remove(t, url, "bob", new)
    client.full_resync(confirmed=True)
    assert not [s for s in pending_states.pending_states(laptop) if y in s.summary]
    _client(alice, url).pull()
    assert _password(alice, y) == "hers" and _password(alice, t["x"]) == "v1"


@pytest.mark.parametrize("what", [*STOPPERS, "the server refuses it"])
@pytest.mark.parametrize("tab", ["new tab", "old tab"])
def test_no_item_stops_a_removal_on_the_page(server, tmp_path, monkeypatch, tab, what):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    old = _key_of(t["laptop"], t["fin"])
    page = _page(url, tmp_path) if tab == "old tab" else None
    y = _refused_item(url, t, monkeypatch) if what == "the server refuses it" else _bad_item(db, url, t, what)
    if page:
        assert page.do("refresh")["error"] is None
    else:
        page = _page(url, tmp_path)
    try:
        said = []
        for member in ("carol", "alice"):  # somebody else, and the item's author
            answer = page.do("revoke", user_id=t[f"{member}_id"])
            assert all(line.startswith("admin.rekey_items_left") for line in answer["alerts"]), answer
            said += answer["alerts"]
            log = teamlog_of(db)
            assert not log.members[t[f"{member}_id"]].active
            assert teamlog.current_key(log, t["fin"]) != old
            old = teamlog.current_key(log, t["fin"])
    finally:
        page.kill()
    # Two keys: the page never takes such an item (rule M), so it has nothing to seal.
    assert any(y in line for line in said) == (what != "two keys"), said
    _client(t["bob"], url).pull()
    assert _password(t["bob"], t["x"]) == "v1"


@pytest.mark.parametrize("what", ["at the last version", "too large sealed again"])
def test_an_own_item_the_re_key_left_fails_no_pull_of_the_page(server, tmp_path, what):  # noqa: F811
    """The admin's own item: the page seals those again after a pull."""
    url, db = server
    t = _team(url, tmp_path)
    y = _bad_item(db, url, {**t, "alice": t["laptop"], "alice_id": t["laptop"].db.get_meta("user_id")}, what)
    page = _page(url, tmp_path)
    try:
        answer = page.do("revoke", user_id=t["carol_id"])
        assert [line.split(" ")[0] for line in answer["alerts"]] == ["admin.rekey_items_left"], answer
        assert y in answer["alerts"][0]
        answer = page.do("refresh")
        assert answer["error"] is None, answer
        assert not [c for c in answer["calls"] if c["method"] == "POST" and y in c.get("objects", ())]
    finally:
        page.kill()


def test_the_pages_sweep_leaves_what_lies_below_a_refused_folder():
    """Sent again, it was refused at the next pull again, without end; over a
    copy the log refused, the page's own copy still goes above it."""
    from tests.test_review8_web_rekey_h4 import STATE, SWEEP
    from tests.test_review_web import _run

    script = STATE + r"""
      ensureSodium = async () => sodium;
      state.outbox = {}; state.syncConflicts = {}; state.kekDekIds = [OLD];
      state.syncObjects.MINE = rec('MINE', 'entry', 'TEAM', 'ADMIN');
      state.refusedCopies = { TEAM: { copy: { version: 2 }, byTeamLog: true } };
      retiredFolderDekIds = () => new Set([OLD]);
      payloadDekId = obj => (['node', 'entry'].includes(obj.object_type) ? OLD : null);
      const pushed = [];
      resealUnderFolderSuccessor = async held => ({ ...held });
      assertTeamLogAllowsWrite = () => {};
      postWebObjects = async objects => { pushed.push(...objects.map(o => o.id)); };
      (async () => { await resealOwnWritesUnderSuccessors(); return pushed.sort(); })()
    """
    assert _run(SWEEP, script) == ["OWN_ORPHAN", "ROOT", "TEAM"]


def _refused_item(url, t, monkeypatch):
    """An item in Fin the server takes from nobody."""
    sub = t["laptop"].create_node("Sub", parent_id=t["fin"])
    y = t["laptop"].create_entry(sub, "y", _pw("y"))
    assert _client(t["laptop"], url).push()["conflicts"] == []
    _client(t["bob"], url).pull()
    owner = personal_tree.tree_owner

    async def tree_owner(cur, place, cache):
        return "01SOMEBODY0000000000000000" if place == sub else await owner(cur, place, cache)

    monkeypatch.setattr(personal_tree, "tree_owner", tree_owner)
    return y


def test_an_item_the_server_refuses_follows_once_it_can(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    old = _key_of(t["laptop"], t["fin"])
    with monkeypatch.context() as refusing:
        y = _refused_item(url, t, refusing)
        new = _remove(t, url, "carol", old)
        assert [c["id"] for c in _client(t["laptop"], url).push()["conflicts"]] == [y]
        new = _remove(t, url, "alice", new)
        _client(t["bob"], url).pull()
        assert _password(t["bob"], y) == "y"  # the copy he holds; it names the first key
    assert _client(t["laptop"], url).push()["conflicts"] == []
    assert _sealed_with(_server_object(db, y)) == new
    _client(t["bob"], url).pull()
    assert _password(t["bob"], y) == "y"


# ── Rule M: an item sealed with two keys (leak L3) ──

def _behind_a_name_in_fin(db, t, item):
    """The sealed fields of ``item`` behind a name Alice sealed with Fin's key,
    at the version the fields are sealed for, so that both parts open."""
    row, fin = _server_object(db, item), _key_of(t["alice"], t["fin"])
    payload, version = bytes(row["payload"]), row["version"]
    data = payload[4 + int.from_bytes(payload[:4], "big"):]
    _plant(db, t, item, [_seal(t["alice"], fin, item, version, NAME, BlobKind.ENTRY_META), data],
           version, parent=t["fin"])
    return data


@pytest.mark.parametrize("tab", ["new tab", "old tab"])
def test_the_page_neither_shows_nor_seals_an_item_sealed_with_two_keys(
        server, tmp_path, monkeypatch, tab):  # noqa: F811
    """Alice, with the server, puts the fields of the admin's private item
    behind a name sealed with Fin's key. Opened, the next save or re-key would
    seal the admin's secret with Fin's key."""
    url, db = server
    t = _team(url, tmp_path)
    page = _page(url, tmp_path) if tab == "old tab" else None
    secret = t["laptop"].create_entry(t["laptop"].db.get_meta("root_node_id"), "mine", _pw("ADMIN-SECRET"))
    _client(t["laptop"], url).push()
    if page:
        assert page.do("refresh")["error"] is None
    data = _behind_a_name_in_fin(db, t, secret)
    planted = bytes(_server_object(db, secret)["payload"])
    page = page or _page(url, tmp_path)
    try:
        shown = page.do("refresh")
        assert shown["error"] is None
        assert not [e for e in shown["view"]["entries"] if e["id"] == secret and e.get("parent") == t["fin"]
                    and e.get("password") == "ADMIN-SECRET"], shown["view"]
        page.do("save_object", mode="entry", id=secret, name="renamed")
        assert page.do("revoke", user_id=t["carol_id"])["error"] is None
    finally:
        page.kill()
    now = bytes(_server_object(db, secret)["payload"])
    assert now[4 + int.from_bytes(now[:4], "big"):] == data and now == planted
    assert not teamlog_of(db).members[t["carol_id"]].active


ONE_KEY = """return (() => {
    const ownDekId = (OWN);  // the harness puts payloadDekId in its place
    const one = (key) => { const b = new Uint8Array(60); b.set([1, 1, 2]);
                           b.set(new TextEncoder().encode(key), 3); return b; };
    const entry = (a, b) => ({ object_type: 'entry', payload: Buffer.from(
        new Uint8Array([0, 0, 0, 60, ...one(a), ...one(b)])).toString('base64') });
    return [entry(ids.K1, ids.K1), entry(ids.K1, ids.K9)].map(
        o => [payloadDekId(o), sealingDekId(o), ownDekId(o)]);
})()"""


def test_an_item_sealed_with_two_keys_names_none():
    from tests.team_log_vectors import K
    from tests.test_review_web import _function
    from tests.test_team_log_web_rekey import _run, _team as log_team

    assert _run(ONE_KEY.replace("OWN", _function("encryptedPayloadDekId")), log_team()) == [[K[1]] * 3, [None] * 3]


# ── Rule P: the log lets in whom this account's own re-key removed (leak L2) ──

def _carol_is_back(server, tmp_path, monkeypatch):  # noqa: F811
    _no_put_back(monkeypatch)
    run = _web_revocation_lost_with_the_log(server, tmp_path, monkeypatch)
    assert teamlog_of(run.db).members[run.carol_id].active
    return run


def _both_are_out(run):
    log = teamlog_of(run.db)
    current = teamlog.current_key(log, run.folder)
    assert not log.members[run.carol_id].active and not log.members[run.bob_id].active
    assert not [o for o in run.db._storage["vault_objects"] if o["object_type"] == "envelope"
                and o.get("parent_ref") == current and not o.get("is_deleted")
                and o.get("target_user_id") in (run.carol_id, run.bob_id)]


def test_the_page_seals_nothing_to_a_member_its_lost_removal_named(server, tmp_path, monkeypatch):  # noqa: F811
    run = _carol_is_back(server, tmp_path, monkeypatch)
    page = _page(run.url, tmp_path)
    try:
        said = page.do("revoke", user_id=run.bob_id)
        assert "admin.rekey_removed_is_back" in str(said["error"]) + str(said["alerts"]), said
        assert run.carol_id in str(said["error"]) + str(said["alerts"])
        assert teamlog.current_key(teamlog_of(run.db), run.folder) == run.k1  # nothing sent
        for member in (run.carol_id, run.bob_id):  # the way out it names
            said = page.do("revoke", user_id=member)
            assert (said["error"] or "admin.rekey_legacy_kept").startswith("admin.rekey_legacy_kept"), said
    finally:
        page.kill()
    _both_are_out(run)


def test_the_desktop_seals_nothing_to_a_member_its_lost_removal_named(server, tmp_path, monkeypatch):  # noqa: F811
    run = _carol_is_back(server, tmp_path, monkeypatch)
    client = _client(run.laptop, run.url)
    with pytest.raises(revocation.RekeyPending, match=f"remove {run.carol_id} again first"):
        revocation.revoke_member(run.laptop, client, run.bob_id)
    assert not pending_states.rekey_batch(run.laptop.db)
    result = _sync(run.laptop, run.url)  # refused again: named, and the rest of the push goes on
    assert f"remove {run.carol_id} again first" in result["too_large"][run.bob_id]
    assert any(run.bob_id in line and run.carol_id in line
               for _w, line in revocation.push_report(run.laptop, result))
    assert revocation.queued_revocations(run.laptop) == [run.bob_id]
    revocation.revoke_member(run.laptop, client, run.carol_id)
    for _ in range(2):
        _sync(run.laptop, run.url)
    assert revocation.queued_revocations(run.laptop) == []
    _both_are_out(run)


@pytest.mark.parametrize("by", ["this admin", "another account"])
def test_the_desktop_goes_on_past_a_member_let_in_again_by_this_admin(
        server, tmp_path, monkeypatch, by):  # noqa: F811
    run = _carol_is_back(server, tmp_path, monkeypatch)
    client = _client(run.laptop, run.url)
    revocation.grant_member(run.laptop, client, run.carol_id, run.folder, "write",
                            confirm_fingerprint=lambda _fp: True)
    if by == "this admin":
        assert revocation.revoke_member(run.laptop, client, run.bob_id) >= 1
        assert teamlog_of(run.db).members[run.carol_id].active
        return
    run.laptop.db.execute("UPDATE access_envelopes SET created_by = ? WHERE user_id = ?", (run.bob_id, run.carol_id))
    monkeypatch.setattr(client, "pull", lambda *a, **k: {})  # the row stays as changed
    with pytest.raises(revocation.RekeyPending, match="again first"):
        revocation.revoke_member(run.laptop, client, run.bob_id)


def test_the_desktop_minds_no_member_the_log_has_out(server, tmp_path, monkeypatch):  # noqa: F811
    from sezam.vault.lost_rekey_record import RemovedMemberIsBack, refuse_if_removed_is_back

    run = _carol_is_back(server, tmp_path, monkeypatch)
    ask = [run.laptop, local_team_state(run.laptop.db), [run.k1], set()]
    with pytest.raises(RemovedMemberIsBack):
        refuse_if_removed_is_back(*ask)
    refuse_if_removed_is_back(*ask[:3], {run.carol_id})  # removed here, the log does not say so yet
    # Only an envelope sealed after the lost removal says she was let in again.
    row = dict(run.laptop.db.fetchone("SELECT * FROM access_envelopes WHERE user_id = ? AND created_by = ?",
                                      (run.bob_id, run.laptop.db.get_meta("user_id"))))
    row.update(id="01J0000000" + row["id"][10:], user_id=run.carol_id, dek_id=run.k1)
    run.laptop.db.execute(f"INSERT INTO access_envelopes ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                          tuple(row.values()))
    with pytest.raises(RemovedMemberIsBack):
        refuse_if_removed_is_back(*ask)
    client = _client(run.laptop, run.url)
    client.queue_team_changes([("member.remove", {"user_id": run.carol_id})])
    client.flush_team_log()
    ask[1] = local_team_state(run.laptop.db)
    refuse_if_removed_is_back(*ask)


def test_the_desktop_follows_two_lost_re_keys_in_a_row(server, tmp_path, monkeypatch):  # noqa: F811
    """The first lost re-key made k2 (it removed Carol), the second k3 from
    k2 (it removed Bob): Bob is noticed too."""
    from sezam.vault import dek, lost_rekey_record as rule

    run = _carol_is_back(server, tmp_path, monkeypatch)
    laptop = run.laptop
    team = local_team_state(laptop.db)
    (k2, k1_raw), = rule._own_successors(laptop, team).items()
    k2_raw, k3, k3_raw = bytes(laptop.dek_mgr.unlock_dek(k2)), "01K0000000AAAAAAAAAAAAAAAA", b"\x33" * 32
    laptop.db.execute("PRAGMA foreign_keys = OFF")
    laptop.db.execute(
        "INSERT INTO dek_archive (id, replaced_by, encrypted_dek, archived_at, version) VALUES (?, ?, x'00', 0, 1)",
        (dek.removal_archive_id(k3, k3_raw, run.bob_id), k3))
    monkeypatch.setattr(rule, "_own_successors", lambda *_a: {k2: k1_raw, k3: bytearray(k2_raw)})
    unlock = laptop.dek_mgr.unlock_dek
    monkeypatch.setattr(laptop.dek_mgr, "unlock_dek", lambda key, *a, **k: bytearray(k3_raw) if key == k3 else unlock(key, *a, **k))
    with pytest.raises(rule.RemovedMemberIsBack, match=run.bob_id):
        rule.refuse_if_removed_is_back(laptop, team, [run.k1], {run.carol_id})


def test_a_re_key_nobody_was_removed_for_waits_too(server, tmp_path, monkeypatch):  # noqa: F811
    """Bob's access is lowered: the push re-keys his folder (as after a
    handover). It waits, the rest of the push goes on, and it is made once
    Carol is removed again."""
    run = _carol_is_back(server, tmp_path, monkeypatch)
    client = _client(run.laptop, run.url)
    for level in ("write", "read"):
        revocation.grant_member(run.laptop, client, run.bob_id, run.folder, level, confirm_fingerprint=lambda _fp: True)
    x = run.laptop.create_entry(run.folder, "x", _pw("since"))
    other = run.laptop.create_node("Another folder")
    result = _sync(run.laptop, run.url)
    assert result["handover_rekeyed"] == {} and _server_object(run.db, other)
    assert teamlog.current_key(teamlog_of(run.db), run.folder) == run.k1
    revocation.revoke_member(run.laptop, client, run.carol_id)
    _sync(run.laptop, run.url)
    log = teamlog_of(run.db)
    assert teamlog.current_key(log, run.folder) != run.k1 and not log.members[run.carol_id].active
    _sync(run.bob, run.url)
    assert _password(run.bob, x) == "since"


REMOVED_IS_BACK = """(async () => {
    t = (key, args) => key + JSON.stringify(args || {});
    const [K2, V] = [KEY2, VARIANT], early = '01J0000000', late = '01J9000000';
    state.deks[K2] = new Uint8Array(32).fill(2);
    state.kekDekIds = V === 'not own' ? [ids.K8] : [ids.K8, K2];
    state.syncObjects[K2] = rec(K2, 'dek', ids.F1, ids.A, null, { scope: 'folder' });
    const named = V === 'being removed' ? ids.C : ids.B;
    let opened = null;
    const id = V === 'nobody' ? 'ARCHIVE_OF_NOBODY' :
        '01J5000000' + removalArchiveId(K2, state.deks[K2], named, sodium).slice(10);
    state.syncObjects[id] = rec(id, 'dek_archive', K2, V === 'archive by bob' ? ids.B : ids.A, null);
    for (const obj of Object.values(state.syncObjects)) {
        if (obj.object_type === 'envelope') { delete state.syncObjects[obj.id]; }
    }
    const give = (when, user, dek, signer) => {
        const eid = when + dek.slice(10, 20) + user.slice(-6);
        state.syncObjects[eid] = { ...env(eid, dek, user, 'read'), signer };
    };
    give(early, ids.B, ids.K1, ids.A);
    give(early, ids.C, ids.K1, ids.A);
    if (V.startsWith('two lost in a row')) {  // the second one (key K3) removed B, the first one nobody known
        const K3 = KEY3, second = '01J6000000' + removalArchiveId(K3, new Uint8Array(32).fill(3), ids.B, sodium).slice(10);
        state.deks[K3] = new Uint8Array(32).fill(3);
        state.kekDekIds.push(K3);
        state.syncObjects[K3] = rec(K3, 'dek', ids.F1, ids.A, null, { scope: 'folder' });
        state.syncObjects[second] = rec(second, 'dek_archive', K3, ids.A, null);
        const first = '01J5000000' + 'NOBODY';
        state.syncObjects[first] = { ...state.syncObjects[id], id: first };
        delete state.syncObjects[id];
        opened = { [first]: 1, [second]: 2 };
    }
    if (V === 'let in again') give(late, ids.B, ids.K1, ids.A);
    if (V === 'let in again under the lost key') give(late, ids.B, K2, ids.A);
    if (V === 'let in by bob') give(late, ids.B, ids.K1, ids.B);
    if (V === 'another let in') give(late, ids.D, ids.K1, ids.A);
    if (V === 'under another key') give(late, ids.B, ids.K9, ids.A);
    unwrapDEK = (_bytes, _key, aid) => {
        const old = opened ? opened[aid] : aid === id && 1;
        if (!old) throw new Error('not an archive under this key');
        return new Uint8Array(32).fill(old);
    };
    const said = await attempt();
    return typeof said === 'string' ? said : 'went on';
})()"""


@pytest.mark.parametrize("variant, stops", [
    ("as lost", True), ("two lost in a row", True), ("let in by bob", True), ("another let in", True), ("under another key", True),
    ("let in again", False), ("let in again under the lost key", False), ("being removed", False),
    ("nobody", False), ("not own", False), ("archive by bob", False), ("removed for good", False),
])
def test_the_pages_rule_for_a_removed_member_who_is_back(variant, stops):
    from tests.team_log_vectors import A, B, K
    from tests.test_team_log_web_rekey import _run, _team as log_team

    log = log_team()
    if variant == "removed for good":
        log.add("member.remove", A, {"user_id": B.uid})
    said = _run(REMOVED_IS_BACK.replace("KEY2", json.dumps(K[2])).replace("KEY3", json.dumps(K[3])).replace("VARIANT", json.dumps(variant)), log)
    assert ("rekey_removed_is_back" in said and B.uid in said) if stops else said == "went on", said


# ── A lost race is rebased; the items go alone only after that ──

def _between_the_tries(monkeypatch, *steps):
    """Before each atomic send of a re-key: the next step. Returns what each
    of those sends carried."""
    sent, left, send = [], list(steps), SyncClient._send_push

    def wrapped(self, objects, atomic_batch, *args, **kwargs):
        if atomic_batch:
            sent.append({obj["id"] for obj in objects})
            if left:
                left.pop(0)()
        return send(self, objects, atomic_batch, *args, **kwargs)

    monkeypatch.setattr(SyncClient, "_send_push", wrapped)
    return sent


def _team_with_alices_x(url, tmp_path):
    """x is Alice's, so that she and the admin may both change it."""
    t = _team(url, tmp_path)
    t["x"] = t["alice"].create_entry(t["fin"], "hers", _pw("v1"))
    for name in ("alice", "laptop", "bob"):
        _sync(t[name], url)
    return t


def _alice_writes(db, t, value):
    """The server takes Alice's write while the folder waits for its re-key
    (an honest one refuses it: 'folder waits for a re-key')."""
    key = _key_of(t["alice"], t["fin"])

    def write():
        version = _server_object(db, t["x"])["version"] + 1
        _plant(db, t, t["x"], [
            _seal(t["alice"], key, t["x"], version, NAME, BlobKind.ENTRY_META),
            _seal(t["alice"], key, t["x"], version, json.dumps({"fields": _pw(value)}).encode(), BlobKind.ENTRY_DATA),
        ], version)
    return write


@pytest.mark.parametrize("races", [1, 2, 3])
def test_a_lost_race_is_rebased_and_nothing_of_it_is_lost(server, tmp_path, monkeypatch, races):  # noqa: F811
    url, db = server
    t = _team_with_alices_x(url, tmp_path)
    old = _key_of(t["laptop"], t["fin"])
    sent = _between_the_tries(monkeypatch, *[_alice_writes(db, t, f"edit {n}") for n in range(1, races + 1)])
    new = _remove(t, url, "carol", old)
    assert [t["x"] in ids for ids in sent] == [True, True, False][:max(races, 1) + 1]
    for _ in range(3):
        for vault in (t["laptop"], t["bob"], t["alice"]):
            _sync(vault, url)
    if races == 3:  # the item alone met one more write: both copies are kept, nothing is taken over
        assert [r["object_id"] for r in t["laptop"].db.fetchall("SELECT object_id FROM sync_conflicts")] == [t["x"]]
        _client(t["laptop"], url).resolve_conflict(t["x"], "server")
        for vault in (t["laptop"], t["bob"], t["alice"]):
            _sync(vault, url)
    assert not t["laptop"].db.fetchall("SELECT object_id FROM sync_conflicts")
    assert _sealed_with(_server_object(db, t["x"])) == new
    for name in ("laptop", "bob", "alice"):
        assert _password(t[name], t["x"]) == f"edit {races}", name
    assert stay_lines(t["laptop"].db) == []


@pytest.mark.parametrize("races", [1, 2])
def test_an_unsent_rename_meets_the_lost_race_as_a_conflict(server, tmp_path, monkeypatch, races):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    laptop, old = t["laptop"], _key_of(t["laptop"], t["fin"])
    s = t["alice"].create_node("Sub", parent_id=t["fin"])
    for vault in (t["alice"], laptop, t["bob"]):
        _sync(vault, url)
    laptop.rename_node(s, "the admin's")

    def renames():
        version = _server_object(db, s)["version"] + 1
        _plant(db, t, s, [_seal(t["alice"], old, s, version, NAME, BlobKind.NODE_META)], version)

    _between_the_tries(monkeypatch, *[renames] * races)
    new = _remove(t, url, "carol", old)
    _sync(laptop, url)
    assert [r["object_id"] for r in laptop.db.fetchall("SELECT object_id FROM sync_conflicts")] == [s]
    _client(laptop, url).resolve_conflict(s, "local")
    for vault in (laptop, t["bob"], laptop, t["bob"]):
        _sync(vault, url)
    assert "the admin's" in [node["name"] for node in t["bob"].list_nodes(t["fin"])]
    assert bytes(_server_object(db, s)["payload"])[3:29].decode() == new


@pytest.mark.parametrize("races", [1, 2])
def test_an_unsent_edit_meets_the_lost_race_as_a_conflict(server, tmp_path, monkeypatch, races):  # noqa: F811
    url, db = server
    t = _team_with_alices_x(url, tmp_path)
    laptop, old = t["laptop"], _key_of(t["laptop"], t["fin"])
    laptop.update_entry(t["x"], fields=_pw("the admin's"))
    _between_the_tries(monkeypatch, *[_alice_writes(db, t, f"edit {n}") for n in range(1, races + 1)])
    new = _remove(t, url, "carol", old)
    _sync(laptop, url)
    assert [r["object_id"] for r in laptop.db.fetchall("SELECT object_id FROM sync_conflicts")] == [t["x"]]
    assert _password(laptop, t["x"]) == "the admin's"  # hers, not sent
    _client(laptop, url).resolve_conflict(t["x"], "local")
    for vault in (laptop, t["bob"], laptop, t["bob"]):
        _sync(vault, url)
    assert _password(t["bob"], t["x"]) == "the admin's"
    assert _sealed_with(_server_object(db, t["x"])) == new


@pytest.mark.parametrize("named", ["an item and a key", "nothing"])
def test_a_refused_key_or_envelope_still_stops_the_re_key(server, tmp_path, monkeypatch, named):  # noqa: F811
    """A server that refuses more than items, or says not what, gets nothing sent without it."""
    url, _db = server
    t = _team_with_alices_x(url, tmp_path)
    client, tries = _client(t["laptop"], url), []

    def refuse(self, objects, atomic_batch, *args, **kwargs):
        assert atomic_batch
        tries.append(objects)
        dek = next(o["id"] for o in objects if o["object_type"] == "dek")
        raise _RekeyBatchConflict([{"id": i, "error": "no"} for i in (t["x"], dek) if named != "nothing"])

    with monkeypatch.context() as patched:
        patched.setattr(SyncClient, "_send_push", refuse)
        with pytest.raises(revocation.RekeyPending):
            revocation.revoke_member(t["laptop"], client, t["carol_id"])
    assert len(tries) == 2 and all(any(o["id"] == t["x"] for o in objects) for objects in tries)
    batch = pending_states.rekey_batch(t["laptop"].db)
    assert batch and "items_alone" not in batch
    _sync(t["laptop"], url)
    assert not pending_states.rekey_batch(t["laptop"].db)


def test_a_server_that_goes_on_naming_items_is_not_asked_without_end(server, tmp_path, monkeypatch):  # noqa: F811
    """The keys went without the items and it still names one of them."""
    url, _db = server
    t = _team(url, tmp_path)
    tries = []

    def refuse(self, objects, atomic_batch, *args, **kwargs):
        tries.append({o["id"] for o in objects})
        if len(tries) > 6:
            raise ConnectionError("asked without end")
        raise _RekeyBatchConflict([{"id": t["x"], "error": "no"}])

    with monkeypatch.context() as patched:
        patched.setattr(SyncClient, "_send_push", refuse)
        with pytest.raises(revocation.RekeyPending):
            revocation.revoke_member(t["laptop"], _client(t["laptop"], url), t["carol_id"])
    assert [t["x"] in ids for ids in tries] == [True, True, False, False]  # and once more after a pull
    _sync(t["laptop"], url)
    assert not pending_states.rekey_batch(t["laptop"].db)


def test_an_item_that_goes_bad_while_the_re_key_waits_stops_nothing(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    t = _team_with_alices_x(url, tmp_path)
    old = _key_of(t["laptop"], t["fin"])

    def spoil():
        row = _server_object(db, t["x"])
        _plant(db, t, t["x"], [_seal(t["alice"], old, t["x"], row["version"] + 1, NAME, BlobKind.ENTRY_META, raw=b"\7" * 32),
                               _seal(t["alice"], old, t["x"], row["version"] + 1, FIELDS, BlobKind.ENTRY_DATA)],
               row["version"] + 1)

    sent = _between_the_tries(monkeypatch, spoil)
    new = _remove(t, url, "carol", old)
    assert [t["x"] in ids for ids in sent] == [True, False]
    _remove(t, url, "bob", new)
    assert not t["laptop"].db.fetchall("SELECT object_id FROM sync_conflicts")


@pytest.mark.parametrize("which", ["subfolder", "shared folder"])
def test_a_title_that_goes_bad_while_the_re_key_waits_stops_nothing(server, tmp_path, monkeypatch, which):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    old = _key_of(t["laptop"], t["fin"])
    folder = t["fin"] if which == "shared folder" else t["alice"].create_node("Sub", parent_id=t["fin"])
    _client(t["alice"], url).push()
    _client(t["laptop"], url).pull()

    def spoil():
        version = _server_object(db, folder)["version"] + 1
        _plant(db, t, folder, [
            _seal(t["alice"], old, folder, version, NAME, BlobKind.NODE_META, raw=b"\7" * 32)], version)

    sent = _between_the_tries(monkeypatch, spoil)
    _remove(t, url, "carol", old)
    assert [folder in ids for ids in sent] == [True, False]
    assert [line for line in stay_lines(t["laptop"].db) if folder in line]


def test_an_item_that_reaches_the_last_version_while_the_re_key_waits_stays(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    t = _team_with_alices_x(url, tmp_path)
    old = _key_of(t["laptop"], t["fin"])

    def last():
        _plant(db, t, t["x"], [_seal(t["alice"], old, t["x"], LAST, NAME, BlobKind.ENTRY_META),
                               _seal(t["alice"], old, t["x"], LAST, FIELDS, BlobKind.ENTRY_DATA)], LAST)

    _between_the_tries(monkeypatch, last)
    _remove(t, url, "carol", old)
    assert _client(t["laptop"], url).push()["conflicts"] == []  # not queued one past it
    assert _password(t["laptop"], t["x"]) == "b"
    assert [line for line in stay_lines(t["laptop"].db) if t["x"] in line and "last version" in line]


def test_the_trash_of_a_folder_held_by_an_envelope_goes_along(server, tmp_path, monkeypatch):  # noqa: F811
    """A deleted item is sealed below its version: it still opens."""
    url, _db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    laptop.delete_entry(t["x"])
    _client(laptop, url).push()
    monkeypatch.setattr(laptop.dek_mgr, "opened_by_envelope", lambda _key: True)
    sent = _between_the_tries(monkeypatch)
    _remove(t, url, "carol", _key_of(laptop, t["fin"]))
    assert [t["x"] in ids for ids in sent] == [True]


def test_a_rolled_back_server_gets_no_keys_without_the_items(server, tmp_path, monkeypatch):  # noqa: F811
    """The pull before the items go alone meets an older server: nothing is
    sent on it, and the re-key goes out once that is settled."""
    url, db = server
    t = _team_with_alices_x(url, tmp_path)
    laptop, old, pull = t["laptop"], _key_of(t["laptop"], t["fin"]), SyncClient.pull
    sent = _between_the_tries(monkeypatch, *[_alice_writes(db, t, f"edit {n}") for n in (1, 2)])

    def older(self, *args, **kwargs):
        if len(sent) == 2:
            return {"rollback_warning": "the server went back"}
        return pull(self, *args, **kwargs)

    with monkeypatch.context() as patched:
        patched.setattr(SyncClient, "pull", older)
        revocation.revoke_member(laptop, _client(laptop, url), t["carol_id"])
    assert len(sent) == 2 and "items_alone" not in pending_states.rekey_batch(laptop.db)
    for vault in (laptop, laptop, t["bob"]):
        _sync(vault, url)
    assert _key_of(laptop, t["fin"]) != old and _password(t["bob"], t["x"]) == "edit 2"


def test_a_delete_made_while_the_items_wait_still_goes(server, tmp_path, monkeypatch):  # noqa: F811
    """An unsent edit was held, the items were to go alone, the network failed;
    then the admin deletes the item. The delete stands and is sent."""
    url, db = server
    t = _team_with_alices_x(url, tmp_path)
    laptop, old = t["laptop"], _key_of(t["laptop"], t["fin"])
    laptop.update_entry(t["x"], fields=_pw("the admin's"))

    def fails():
        raise ConnectionError("no network")

    with monkeypatch.context() as patched:
        _between_the_tries(patched, *[_alice_writes(db, t, f"edit {n}") for n in (1, 2)], fails)
        with pytest.raises(revocation.RekeyPending):
            revocation.revoke_member(laptop, _client(laptop, url), t["carol_id"])
    assert pending_states.rekey_batch(laptop.db)["items_alone"]
    laptop.delete_entry(t["x"])
    result = _sync(laptop, url)
    assert result["conflicts"] == [] and _server_object(db, t["x"])["is_deleted"]
    assert _key_of(laptop, t["fin"]) != old
    trash.restore_entry(laptop, t["x"])
    assert _sync(laptop, url)["conflicts"] == [] and _password(laptop, t["x"]) == "edit 2"


def test_the_audit_keeps_whose_copy_was_refused(server, tmp_path):  # noqa: F811
    """With the refused copy it sets apart: else the reseal no longer goes over
    a write its author may not make (sync_writers.AUTHOR_REFUSED_META)."""
    from sezam.vault.sync_writers import AUTHOR_REFUSED_META, REFUSED_COPIES_META

    url, _db = server
    t = _team(url, tmp_path)
    client = _client(t["laptop"], url)
    t["laptop"].db.set_meta_json(REFUSED_COPIES_META, {t["x"]: [7, "h"]})
    t["laptop"].db.set_meta_json(AUTHOR_REFUSED_META, {t["x"]: "h", "gone": "g"})
    judged, noted = client._without_copies_refused_here(
        [{"id": t["x"], "object_type": "entry", "version": 7, "payload_hash": "h"}])
    assert judged == [] and noted[AUTHOR_REFUSED_META] == {t["x"]: "h"}


def test_items_that_went_alone_still_go_when_the_reply_is_lost(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    t = _team_with_alices_x(url, tmp_path)
    laptop, old = t["laptop"], _key_of(t["laptop"], t["fin"])
    sent = _between_the_tries(monkeypatch, *[_alice_writes(db, t, f"edit {n}") for n in (1, 2)])
    request, atomic = SyncClient._request, []

    def lose_the_reply(self, method, path, body=None, *args, **kwargs):
        reply = request(self, method, path, body, *args, **kwargs)
        if (body or {}).get("atomic_batch"):  # the keys landed
            atomic.append(1)
            raise ConnectionError("the reply is lost")
        return reply

    with monkeypatch.context() as patched:
        patched.setattr(SyncClient, "_request", lose_the_reply)
        with pytest.raises(revocation.RekeyPending):
            revocation.revoke_member(laptop, _client(laptop, url), t["carol_id"])
    assert atomic == [1] and [t["x"] in ids for ids in sent] == [True, True, False]
    assert _sealed_with(_server_object(db, t["x"])) == old
    assert pending_states.rekey_batch(laptop.db)["items_alone"]  # this device does not know yet
    for vault in (laptop, laptop, t["bob"]):
        _sync(vault, url)
    new = _key_of(laptop, t["fin"])
    assert new != old and _sealed_with(_server_object(db, t["x"])) == new
    assert _password(t["bob"], t["x"]) == "edit 2"


def test_an_edit_at_the_last_version_holds_back_no_other_change(server, tmp_path):  # noqa: F811
    """The server answers 422 for the whole request when one version is past the last."""
    url, db = server
    t = _team(url, tmp_path)
    y = _bad_item(db, url, t, "at the last version")
    client = _client(t["laptop"], url)
    client.pull()
    t["laptop"].update_entry(y, fields=_pw("one more"))
    other = t["laptop"].create_entry(t["fin"], "other", _pw("o"))
    result = client.push()
    assert [c["error"] for c in result["conflicts"] if c["id"] == y] == [
        "exceeds the server's last version of an object"]
    assert _server_object(db, other)


@pytest.mark.parametrize("refused, sent, left", [
    ("ITEM", ["DEK,ITEM,ITEM2", "DEK,ITEM,ITEM2", "DEK", "DELETE", "clear", "ITEM,ITEM2"], ["ITEM", "OLD"]),
    ("DEK", ["DEK,ITEM,ITEM2", "DEK,ITEM,ITEM2"], None),
    ("", ["DEK,ITEM,ITEM2", "DEK,ITEM,ITEM2"], None),
])
def test_the_page_sends_the_keys_without_the_items_only_when_an_item_is_refused(refused, sent, left):
    """Two tries with everything first; a refused key, or a refusal that names
    nothing, stops the removal as before. What followed alone is not named."""
    from tests.test_web_rekey_journal_too_large_r5s3 import FUNCTIONS, SETUP, _run

    out = _run([*FUNCTIONS, "sendItemsAfterTheirKeys"], SETUP + f"const REFUSED = {json.dumps(refused)};" + """
        journal = null;
        state.outboxOps = [];
        globalThis.webOutboxOps = () => state.outboxOps;
        globalThis.changeWebOutboxOps = async change => { state.outboxOps = change([...state.outboxOps]); };
        globalThis.saveWebDirtyState = async (_objects, _conflicts, _s, ops) => { state.outboxOps = ops; };
        globalThis.retiredFolderDekIds = () => new Set();
        globalThis.pullAndBuildTree = () => sendItemsAfterTheirKeys({});
        globalThis.splitForPush = objects => [objects];
        const all = () => ['DEK', 'ITEM', 'ITEM2'].map(
            id => ({ ...obj(id, 10), object_type: id === 'DEK' ? 'dek' : 'entry' }));
        globalThis.buildWebRekeyBatch = async () => ({ objects: all(), folders_rekeyed: 1, left_out: ['OLD'] });
        globalThis.apiFetch = async (path, opts) => {
            if (opts.method === 'DELETE') { calls.push('DELETE'); return {}; }
            const ids = opts.body.objects.map(o => o.id);
            calls.push(ids.join(','));
            if (opts.body.atomic_batch === false) {
                return { accepted: ids.filter(id => id !== REFUSED).map(id => ({ id })), conflicts: [] };
            }
            if (!REFUSED || ids.includes(REFUSED)) {
                throw Object.assign(new Error('refused'), {
                    status: 409, detail: { conflicts: REFUSED ? [{ id: REFUSED, error: 'no' }] : [] } });
            }
            return { accepted: ids.map(id => ({ id })), conflicts: [] };
        };
        let done = null;
        globalThis.alert = () => {};
        globalThis.t = (key, args) => { if (args?.items) done = args.items.match(/\\w+/g).sort(); return key; };
        const err = await attempt(() => finishWebRevocation('BOB', {}));
        return { err, calls, left: done };
    """)
    assert out["calls"] == sent, out
    assert out["left"] == left and (out["err"] is None) == (left is not None)
