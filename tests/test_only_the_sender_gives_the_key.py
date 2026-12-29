"""What goes out of the folders of a team, looked at in the requests (package
3.2, part B1; vault/sync_send.py).
"""

from __future__ import annotations

import base64

import pytest
from nacl.exceptions import CryptoError

from sezam.crypto.aead import BlobKind, decrypt
from sezam.models import ulid_to_bytes
from sezam.vault import outbox, revocation
from sezam.vault.sync_client import SyncClient
from sezam.vault.team_log_local import TeamLogMismatch
from tests.test_integration_client_server import (  # noqa: F401  (server: fixture)
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_r13_r2_launder import _new_desktop


def _typed(value):
    return [{"key": "password", "value": value, "sensitive": True}]


def _parts(obj):
    """[(sealed blob, its kind)] of a folder's or item's object, from a request or the server."""
    payload = obj["payload"]
    payload = base64.b64decode(payload) if isinstance(payload, str) else bytes(payload)
    if obj["object_type"] == "node":
        return [(payload, BlobKind.NODE_META)]
    size = int.from_bytes(payload[:4], "big")
    return [(payload[4:4 + size], BlobKind.ENTRY_META), (payload[4 + size:], BlobKind.ENTRY_DATA)]


def _opened(obj, key):
    """What ``key`` opens of a sent object, b"" when nothing."""
    out = b""
    for blob, kind in _parts(obj):
        for version in (obj["version"], obj["version"] - 1):
            try:
                out += decrypt(blob, key, ulid_to_bytes(obj["id"]), version, kind)
            except CryptoError:
                continue
    return out


@pytest.fixture
def requests(monkeypatch):
    """Every folder and item in a request of any device, as it was sent."""
    sent, send = [], SyncClient._send_push

    def recorded(self, objects, *args, **kwargs):
        sent.extend(dict(o) for o in objects if o["object_type"] in ("node", "entry"))
        return send(self, objects, *args, **kwargs)

    monkeypatch.setattr(SyncClient, "_send_push", recorded)
    return sent


def _unsent(vault):
    return outbox.queued_ids(vault.db, "entries") | outbox.queued_ids(vault.db, "nodes")


def _held(vault, url, item):
    return next((o for o in _client(vault, url)._fetch_pull_pages(0, full_resync=True)["objects"]
                 if o["id"] == item), None)


def _row(vault, item, table="entries"):
    return dict(vault.db.fetchone(f"SELECT * FROM {table} WHERE id = ?", (item,)))


def _value(vault, item):
    return vault.get_field_value(item, "password")


class Team:
    """Ops, shared with Bob (writes) and Carol (reads), holds Bob's x and Sub; Mine is the admin's own.
    ``second`` is another desktop of the admin."""

    def __init__(self, url, tmp_path):
        from sezam import cli

        self.url, self.tmp_path = url, tmp_path
        self.admin = _vault(tmp_path / "admin", "admin")
        self.ops, self.mine = self.admin.create_node("Ops"), self.admin.create_node("Mine")
        cli._server_connect_flow(url, self.admin, PASSWORD)
        for name in ("bob", "carol"):
            member_id, vault = _logged_member(url, tmp_path, self.admin, name, keep=True)
            setattr(self, name, vault)
            setattr(self, f"{name}_id", member_id)
        _share_with_logged_member(url, self.admin, self.bob_id, self.ops, "write")
        _share_with_logged_member(url, self.admin, self.carol_id, self.ops, "read")
        self.sub = self.admin.create_node("Sub", parent_id=self.ops)
        self.own = self.admin.create_entry(self.mine, "own", _typed("mine alone"))
        self.client = _client(self.admin, url)
        assert self.client.push()["conflicts"] == []
        self.bobs = _client(self.bob, url)
        self.bobs.pull()
        self.x = self.bob.create_entry(self.ops, "x", _typed("v1"))
        assert self.bobs.push()["conflicts"] == []
        self.client.pull()
        self.second, self.second_client = _new_desktop(url, tmp_path, "second")

    def key(self, vault, folder):
        key_id, key = vault.dek_mgr.get_dek_for_node(folder)
        return key_id, bytes(key)


@pytest.fixture
def team(server, tmp_path):  # noqa: F811
    url, _db = server
    t = Team(url, tmp_path)
    yield t
    for vault in (t.admin, t.second, t.bob, t.carol):
        vault.lock()


def test_while_the_log_is_refused_the_teams_text_lies_as_it_was_typed(team, requests):
    """Only my own tree goes out then; what I typed for others gets no key and no number."""
    t = team
    mine = t.bob.create_personal_folder("mine")
    assert t.bobs.push()["conflicts"] == []
    t.bob.update_entry(t.x, fields=_typed("for the team"))
    revocation.revoke_member(t.admin, t.client, t.carol_id)
    t.bobs.pull()
    own = t.bob.create_entry(mine, "own", _typed("for me"))
    with t.bob.db.transaction(immediate=True):
        t.bob.db.execute("UPDATE team_log SET hash = ? WHERE seq = (SELECT MAX(seq) FROM team_log)", ("00" * 32,))
    before = _row(t.bob, t.x)
    requests.clear()
    with pytest.raises(TeamLogMismatch):
        t.bobs.push()
    assert {o["id"] for o in requests} == {own}
    assert _row(t.bob, t.x) == before and _value(t.bob, t.x) == "for the team"


def test_the_new_key_of_the_folder_is_given_by_the_sender_in_one_push(team, requests):
    """Bob changes x and makes a new item offline; the admin removes Carol.
    Sent before Bob knows that, the server refuses it, and the next round of
    the same push sends it for who reads Ops now: the new item still as a new one."""
    t = team
    t.bob.update_entry(t.x, fields=_typed("bobs change"))
    new = t.bob.create_entry(t.ops, "bobs new", _typed("bobs new value"))
    old_id = t.key(t.bob, t.ops)[0]
    revocation.revoke_member(t.admin, t.client, t.carol_id)
    requests.clear()
    result = t.bobs.push()

    new_id, now = t.key(t.bob, t.ops)
    assert new_id != old_id and result["conflicts"] == [] and "reseal_waits" not in result
    assert sorted(o["id"] for o in requests if b"bobs" in _opened(o, now)) == sorted((t.x, new))  # each once
    assert _unsent(t.bob) == set() and t.bobs.get_pull_conflicts() == []
    t.client.pull()
    assert (_value(t.admin, t.x), _value(t.admin, new)) == ("bobs change", "bobs new value")


def test_the_key_change_after_keep_mine_goes_above_the_copy_kept_over(team, requests):
    """'Keep mine' leaves the number as it is. The new key of the folder, which
    numbers what it seals itself, takes one above the copy the change builds on."""
    t = team
    t.admin.update_entry(t.x, fields=_typed("mine"))
    t.admin.rename_node(t.sub, "Sub mine")
    for value in ("theirs", "theirs again"):
        t.bob.update_entry(t.x, fields=_typed(value))
        t.second.rename_node(t.sub, f"Sub {value}")
        assert t.bobs.push()["conflicts"] == [] == t.second_client.push()["conflicts"]
    t.client.pull()
    for item, table in ((t.x, "entries"), (t.sub, "nodes")):
        t.client.resolve_conflict(item, "local")
        assert (_row(t.admin, item, table)["version"], _row(t.admin, item, table)["base_version"]) == (2, 3)
    requests.clear()
    revocation.revoke_member(t.admin, t.client, t.carol_id)
    assert {o["version"] for o in requests if o["id"] in (t.x, t.sub)} == {4}
    assert t.client.push()["conflicts"] == [] and t.client.get_pull_conflicts() == []
    assert _held(t.admin, t.url, t.x)["version"] == _held(t.admin, t.url, t.sub)["version"] == 4
    t.bobs.pull()
    assert _value(t.bob, t.x) == "mine"
    assert "Sub mine" in {n["name"] for n in t.bob.list_nodes(t.ops)}
