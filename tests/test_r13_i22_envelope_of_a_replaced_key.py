"""R13 I22: an envelope of a folder key that was lost and replaced since.

The second desktop re-keyed folder F (K1 to K2). The laptop had not synced yet
when the server lost its database, and reseeded it: F came back under K1. The
second desktop's full resync put the team log back and queued K2 again with the
envelopes of its readers. Before its next push the laptop synced: the log names
K2, which neither it nor the server has, so it made K3 from K1 (lost_log_key).
No archive says that K3 replaced K2, and that was the only thing the second
desktop asked: its envelopes of K2 stayed queued, the server refused them on
every push ('envelope references unknown DEK') and 'sezam status' said that
'sezam push' sends them. An identity rotation made in that window carried such
an envelope and was refused whole, so nothing of that desktop went out any
more; a grant that waited for its access.set never arrived. An honest server
is enough. Now the log decides.

Nobody needs K2 (operator rule x1): what the second desktop held under it goes
out under K3, which every reader the log names gets.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from nacl.exceptions import CryptoError

from sezam import teamlog
from sezam.models import new_ulid
from sezam.vault import outbox, pending_states, revocation, trash
from sezam.vault.key_resend import _header_key
from sezam.vault.reseed import rejoin_server, reseed_server
from sezam.vault.sync_client import SyncClient
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_archives_sent_again import _keys, _new_laptop, _served
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_restore_requeued_rekey import _grant, _pw, _reads, _resync, _revoke, _team
from tests.test_r13_rotation_meets_a_key_the_log_lost import _rotate, _take_the_rotation_over
from tests.test_team_log_desktop import _forget_server_cache


def _payload_keys(team, live_only=False) -> set[str]:
    """The keys the folders and items on the server are sealed with."""
    found = set()
    for obj in team.db._storage["vault_objects"]:
        if obj["object_type"] in ("node", "entry") and not (live_only and obj["is_deleted"]):
            payload = bytes(obj["payload"])
            meta = payload if obj["object_type"] == "node" else payload[4:4 + int.from_bytes(payload[:4], "big")]
            found.add(_header_key(meta))
    return found


def _queued_envelopes(vault, key) -> list[str]:
    return [row["id"] for row in vault.db.fetchall("SELECT id FROM access_envelopes WHERE dek_id = ?", (key,))
            if outbox.is_pending(vault.db, outbox.ENVELOPE, row["id"])]


@pytest.fixture
def lost(request, server, tmp_path, monkeypatch):  # noqa: F811
    """Dave reads F, Carol writes it; Eve is in the team, F is not hers. The
    laptop is about to sync; the second desktop has not pushed. K2 is its own
    (or, with "a third one", of a desktop that is gone: it pulled K2's envelopes)."""
    team = _team(server, tmp_path, monkeypatch)
    dave, eve, carol = (team.vaults[name] for name in ("dave", "eve", "carol"))
    team.other = team.second.create_node("Other")
    _client(team.second, team.url).push()
    _grant(team, team.second, "eve", team.other)
    for vault in (team.laptop, team.second, eve):
        _sync(vault, team.url)
    maker = _new_laptop(team, "third") if getattr(request, "param", "") == "a third one" else team.second
    _grant(team, maker, "dave", team.folder, level="read")
    for vault in (maker, team.second, dave, eve, carol):
        _sync(vault, team.url)
    team.b1 = team.second.create_entry(team.folder, "b1", _pw("of the second"))
    team.gone = team.second.create_entry(team.folder, "gone", _pw("in the trash"))
    _sync(team.second, team.url)
    team.second.delete_entry(team.gone)
    for vault in (team.second, dave, carol):
        _sync(vault, team.url)
    team.k1, team.k2 = _keys(team)

    _wipe(team.db)
    _forget_server_cache()
    assert reseed_server(team.laptop, team.url, PASSWORD)["conflicts"] == []
    for name in ("dave", "eve", "carol"):
        rejoin_server(team.vaults[name], team.url, PASSWORD)
    _resync(team, team.second)
    assert len(_queued_envelopes(team.second, team.k2)) == 2
    return team


def _the_laptop_makes_the_next_key(team) -> None:
    _client(team.laptop, team.url).pull()
    pushed = revocation.push_with_queued_revocations(team.laptop, _client(team.laptop, team.url))
    assert pushed["conflicts"] == [] and list(pushed["handover_rekeyed"].values()) == [1]
    keys = _keys(team)
    assert keys[:2] == [team.k1, team.k2] and len(keys) == 3
    team.k3 = keys[2]


def _pushes_cleanly(team, vault) -> None:
    """'sezam sync', then 'sezam status': nothing refused, nothing left over."""
    client = _client(vault, team.url)
    client.pull()
    assert revocation.push_with_queued_revocations(vault, client)["conflicts"] == []
    assert client.dirty_object_count() == 0
    assert not {s.key for s in pending_states.pending_states(vault)} - {"lone_admin_without_recovery"}


def _well(team, *names, laptop=None) -> None:
    """Everybody the log lets read F reads all of it, on the device they have and
    on a new one; the server holds nothing under the lost key."""
    later = team.second.create_entry(team.folder, "later", _pw("later"))
    for _ in range(2):
        for vault in (team.second, laptop or team.laptop, *(team.vaults[name] for name in names)):
            _pushes_cleanly(team, vault)
    assert team.k2 not in _payload_keys(team)
    new = [_new_laptop(team, f"new-{name}", name) for name in names] + [_new_laptop(team)]
    for vault in (team.second, team.laptop, *(team.vaults[name] for name in names), *new):
        assert [_reads(vault, item) for item in (team.x, team.b1, later)] == ["v1", "of the second", "later"]
        assert team.gone in {item["id"] for item in trash.list_trash(vault)}
    readers = {o["target_user_id"] for o in _served(team, "envelope") if o["parent_ref"] == team.k3}
    assert readers == {team.ids[name] for name in names}


@pytest.mark.parametrize("lost", ["the second", "a third one"], indirect=True)  # who made K2
def test_the_envelopes_of_the_lost_key_do_not_wait_for_ever(lost):
    _the_laptop_makes_the_next_key(lost)
    _pushes_cleanly(lost, lost.second)
    assert not lost.second.db.fetchone("SELECT 1 FROM access_envelopes WHERE dek_id = ?", (lost.k2,))
    _well(lost, "dave", "carol")


def test_an_identity_rotation_made_in_between_goes_out(lost):
    """It was refused whole on every push, and with it all this desktop had.
    Now it follows a push, so the server has K2 before the laptop needs a K3."""
    team = lost
    client = _rotate(team.second, _client(team.second, team.url), team.url)
    client.pull()
    assert client.push()["conflicts"] == [] and not pending_states.rekey_batch(team.second.db)
    assert not _queued_envelopes(team.second, team.k2)
    _take_the_rotation_over(team.laptop, team.url)
    names = ("dave", "carol")
    for name in names:
        member = _client(team.vaults[name], team.url)
        for change in member.pull().get("key_changes") or []:
            member.confirm_tofu_key_change(change, change.new_fingerprint)
    later = team.second.create_entry(team.folder, "later", _pw("later"))
    for _ in range(2):
        for vault in (team.second, team.laptop, *(team.vaults[name] for name in names)):
            _pushes_cleanly(team, vault)
    assert _keys(team) == [team.k1, team.k2]
    new = [_new_laptop(team, f"new-{name}", name) for name in names] + [_new_laptop(team)]
    for vault in (team.second, team.laptop, *(team.vaults[name] for name in names), *new):
        assert [_reads(vault, item) for item in (team.x, team.b1, later)] == ["v1", "of the second", "later"]


def _grant_offline(team, monkeypatch, name, level="write") -> None:
    request = SyncClient._request

    def down(self, method, url, *args, **kwargs):
        if method == "POST" and url.startswith(("/api/sync", "/api/team-log")):
            raise OSError("server lost")
        return request(self, method, url, *args, **kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(SyncClient, "_request", down)
        with pytest.raises(RuntimeError, match="it goes with the next push"):
            _grant(team, team.second, name, team.folder, level)


def test_a_grant_that_waited_goes_onto_the_new_key(lost, monkeypatch):
    """The admin's own decision, reported as going with the next push."""
    team = lost
    _grant_offline(team, monkeypatch, "eve")
    _the_laptop_makes_the_next_key(team)
    _pushes_cleanly(team, team.second)
    assert _state(team.db).access[team.folder][team.ids["eve"]] == "write"
    _resync(team, team.vaults["eve"])  # (it held x as another, unreadable copy of the same version)
    _well(team, "dave", "carol", "eve")


def test_a_reader_who_lacks_the_new_key_gets_it(lost):
    """x1: the dropped envelope is not the last way to F. The new key's envelope
    for Dave is lost too (a cut push, a restore), before any device saw it."""
    team = lost
    _the_laptop_makes_the_next_key(team)
    for vault in (None, team.laptop):
        if vault is None:
            team.db._storage["vault_objects"][:] = [
                o for o in team.db._storage["vault_objects"] if not (
                    o["object_type"] == "envelope" and o["parent_ref"] == team.k3
                    and o["target_user_id"] == team.ids["dave"])]
        else:
            vault.db.execute("DELETE FROM access_envelopes WHERE user_id = ?", (team.ids["dave"],))
    _pushes_cleanly(team, team.second)
    assert not _queued_envelopes(team.second, team.k2)
    _well(team, "dave", "carol")


def test_it_waits_until_the_new_key_is_here(lost):
    """The log came first (the pull stopped after it): what replaced K2 is not
    here, so nothing is decided; the whole pull ends it."""
    team = lost
    _the_laptop_makes_the_next_key(team)
    waiting = _queued_envelopes(team.second, team.k2)
    client = _client(team.second, team.url)
    client._refresh_team_log()
    assert teamlog.current_key(client.team_state(), team.folder) == team.k3
    client._grant_again_on_successors()
    assert _queued_envelopes(team.second, team.k2) == waiting
    client.pull()
    assert _queued_envelopes(team.second, team.k2) == []


@pytest.fixture
def rule(lost):
    """After K3 the laptop removes Carol (K4, tagged) and lowers Dave's
    access (K5), whose archive the second desktop lost."""
    team = lost
    _the_laptop_makes_the_next_key(team)
    _sync(team.second, team.url)
    _revoke(team, team.laptop, "carol")
    _grant(team, team.laptop, "dave", team.folder, level="write")
    _grant(team, team.laptop, "dave", team.folder, level="read")
    for vault in (team.laptop, team.second):
        _sync(vault, team.url)
    keys = _keys(team)
    assert len(keys) == 5
    team.second.db.execute("DELETE FROM dek_archive WHERE replaced_by = ?", (keys[4],))
    client = _client(team.second, team.url)

    def ask(gen, name, grant_waits=True):
        env = {"id": new_ulid(), "dek_id": keys[gen], "user_id": team.ids[name]}
        return client._folder_key_now(env, by_time=False, grant_waits=grant_waits)
    return SimpleNamespace(team=team, keys=keys, ask=ask)


def test_a_later_removal_withholds_a_waiting_grant(rule):
    newest = rule.keys[4]
    # K3 was replaced by the re-key that removed Carol; a grant on K4 is newer.
    assert rule.ask(2, "carol") == (newest, True)
    assert rule.ask(3, "carol") == (newest, False)
    assert rule.ask(2, "dave") == rule.ask(3, "dave") == (newest, False)
    # No waiting grant: the log's readers have the new key, nobody else gets it.
    assert rule.ask(3, "dave", grant_waits=False) == (newest, True)


def test_the_current_key_is_not_replaced(rule):
    assert rule.ask(4, "dave", grant_waits=False) == (None, False)


def test_a_new_key_that_does_not_open_decides_nothing(rule, monkeypatch):
    unlock = rule.team.second.dek_mgr.unlock_dek

    def closed(dek_id):
        if dek_id == rule.keys[4]:
            raise CryptoError("not this one")
        return unlock(dek_id)
    monkeypatch.setattr(rule.team.second.dek_mgr, "unlock_dek", closed)
    assert rule.ask(3, "dave") == (None, False)


def test_a_new_key_the_server_lost_again_decides_nothing(rule):
    """The key store still opens it (D3), but no row here takes its envelope."""
    newest, db = rule.keys[4], rule.team.second.db
    db.execute("DELETE FROM access_envelopes WHERE dek_id = ?", (newest,))
    for table in ("nodes", "entries"):
        db.execute(f"UPDATE {table} SET dek_id = ? WHERE dek_id = ?", (rule.keys[3], newest))
    db.execute("DELETE FROM deks WHERE id = ?", (newest,))
    assert rule.team.second.dek_mgr.unlock_dek(newest)
    assert rule.ask(3, "dave") == (None, False)


@pytest.mark.parametrize("granted_here", [False, True])
def test_a_pulled_envelope_is_sealed_again_only_for_a_grant_made_here(rule, granted_here):
    """Review d615826 H2 stands: it may be a replay, also when it is queued
    again. A grant of this desktop that waits with it is its own decision
    (rekey_abandon puts one there); the pulled level is not (a159e97 H3).
    The replaced key has its archive here (K3 to K4)."""
    team, second = rule.team, rule.team.second
    old, newest, dave = rule.keys[2], rule.keys[3], team.ids["dave"]
    second.db.execute("UPDATE deks SET node_id = NULL WHERE id = ?", (rule.keys[4],))
    second.db.execute("UPDATE deks SET node_id = ? WHERE id = ?", (team.folder, newest))
    second.db.execute("DELETE FROM access_envelopes WHERE user_id = ? AND dek_id IN (?, ?)", (dave, old, newest))
    env = new_ulid()
    second.db.execute(
        "INSERT INTO access_envelopes (id, dek_id, user_id, created_by, access_level, encrypted_dek) "
        "VALUES (?, ?, ?, ?, 'write', ?)", (env, old, dave, second.db.get_meta("user_id"), b"x"))
    second.db.execute("INSERT INTO pulled_envelopes (envelope_id) VALUES (?)", (env,))
    grant = [["access.set", {"folder": team.folder, "user_id": dave, "level": "write"}]]
    if granted_here:
        outbox.put(second.db, outbox.TEAM_GRANT, grant, env)
    assert _queued_envelopes(second, old) == [env]
    client = _client(second, team.url)
    assert client._folder_key_now({"id": env, "dek_id": old, "user_id": dave}, by_time=False) == (newest, False)
    client._grant_again_on_successors()
    rows = second.db.fetchall("SELECT id, dek_id, access_level FROM access_envelopes "
                              "WHERE user_id = ? AND dek_id IN (?, ?)", (dave, old, newest))
    assert [(row["dek_id"], row["access_level"]) for row in rows] == [(newest, "read")] * granted_here
    assert [outbox.body(second.db, outbox.TEAM_GRANT, row["id"]) for row in rows] == [grant] * granted_here
