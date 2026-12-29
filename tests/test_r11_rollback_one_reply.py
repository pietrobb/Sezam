"""R11-P0-4 (review 11 of de4a8891), desktop: one reply is not a rollback.

One unsigned pull reply with a lower head (or another check_token) set a
lasting flag: every later pull and push stopped until a full resync, which
set this device's unsent work aside. A push went out regardless of the flag.

Now the core's gate asks for the head again; only a second reply showing the
rollback sets the flag, a later reply matching the checkpoint clears it, and
while it stands nothing is pushed.
"""

from __future__ import annotations

import copy

from click.testing import CliRunner

from sezam import cli
from sezam.vault.sync_client import SERVER_ROLLBACK_META, SyncClient
from tests.test_ai_r1_snapshots import _cli_env
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)
from tests.test_rollback_commit_token_sm7 import _add, _names, _restore, _two_devices


def _lie_once(monkeypatch, **fields):
    real = SyncClient._fetch_pull_pages
    left = [1]

    def fetch(self, since, *args, **kwargs):
        resp = real(self, since, *args, **kwargs)
        if left[0] and since:
            left[0] -= 1
            resp = {**resp, **fields}
        return resp

    monkeypatch.setattr(SyncClient, "_fetch_pull_pages", fetch)
    return left


def _synced(url, tmp_path):
    laptop, phone = _two_devices(url, tmp_path)
    client = _client(laptop, url)
    _add(laptop, "a")
    client.push()
    client.pull()
    return laptop, phone, client


def test_one_lower_head_then_honest_replies_leave_nothing(server, tmp_path, monkeypatch):  # noqa: F811
    url, _db = server
    laptop, phone, client = _synced(url, tmp_path)
    left = _lie_once(monkeypatch, head_commit_seq=0)
    _add(laptop, "b")

    result = client.pull()

    assert left == [0]
    assert not result.get("rollback_warning"), result
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is None
    assert client.push()["accepted"]
    _client(phone, url).pull()
    assert {"a", "b"} <= _names(phone)


def test_one_other_token_then_honest_replies_leave_nothing(server, tmp_path, monkeypatch):  # noqa: F811
    url, _db = server
    laptop, _phone, client = _synced(url, tmp_path)
    _lie_once(monkeypatch, check_token="made-up")

    assert not client.pull().get("rollback_warning")
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is None


def test_a_consistent_reply_clears_the_flag_and_the_push_goes_out(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop, phone, client = _synced(url, tmp_path)
    # As a push reply alone sets it.
    laptop.db.set_meta(SERVER_ROLLBACK_META, "1")
    _add(laptop, "b")

    pushed = client.push()

    assert not pushed.get("rollback_warning"), pushed
    assert pushed["accepted"]
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is None
    _client(phone, url).pull()
    assert "b" in _names(phone)


def test_a_server_that_went_back_gets_no_push(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    backup = copy.deepcopy(db._storage)
    client = _client(laptop, url)
    _add(laptop, "lost")
    client.push()
    client.pull()
    _restore(db, backup)
    phone_client = _client(phone, url)
    for name in ("p1", "p2", "p3"):
        _add(phone, name)
        phone_client.push()

    assert client.pull().get("rollback_warning")
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is not None
    _add(laptop, "x")
    sent, send = [], SyncClient._send_push
    monkeypatch.setattr(SyncClient, "_send_push", lambda *args: sent.append(1) or send(*args))
    pushed = client.push()

    assert pushed.get("rollback_warning") and not pushed["accepted"], pushed
    assert not sent  # nor does it only rely on the server's refusal
    phone_client.pull()
    assert "x" not in _names(phone)


def test_the_copy_from_before_the_full_resync_restores_and_its_writes_go_out(server, tmp_path):  # noqa: F811
    """Restoring the saved copy brought the flag back: the device asked for a
    full resync again, which set the same work aside again."""
    from sezam.vault.crud import Vault
    from sezam.vault.snapshots import install_staged, stage_file

    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    backup = copy.deepcopy(db._storage)
    client = _client(laptop, url)
    _add(laptop, "lost")
    client.push()
    client.pull()
    _restore(db, backup)
    phone_client = _client(phone, url)
    for name in ("p1", "p2", "p3"):
        _add(phone, name)
        phone_client.push()
    assert client.pull().get("rollback_warning")
    _add(laptop, "x")
    export = tmp_path / "before-resync" / "sezam.db"
    export.parent.mkdir()
    client.full_resync(confirmed=True, dirty_export_path=export)
    assert "x" not in _names(laptop)
    vault_dir = laptop.db.path.parent
    laptop.lock()

    install_staged(vault_dir, stage_file(vault_dir, export, "copy"))
    restored = Vault(vault_dir)
    restored.unlock(PASSWORD)
    assert restored.db.get_meta(SERVER_ROLLBACK_META) is None
    again = _client(restored, url)
    assert not again.pull().get("rollback_warning")
    assert again.push()["accepted"]
    assert {"x", "lost", "p1", "p2", "p3"} <= _names(restored)
    phone_client.pull()
    assert {"x", "lost"} <= _names(phone)
    restored.lock()


def test_a_410_from_tombstone_gc_keeps_the_unsent_work_and_sends_it(server, tmp_path):  # noqa: F811
    """A device away longer than tombstones are kept got a 410, and the only
    way on was a full resync that set its unsent work aside, though the
    server never went back. The pull takes the server's state now, keeps the
    queue and sends it. What was deleted meanwhile stays and is named (R12-N1:
    the unsigned list from 0 proves no delete); deleted here too, it goes."""
    from sezam.vault import pending_states
    from tests.test_full_resync_unsent_r5v6 import _assert_all_there
    from tests.test_integration_client_server import _gc_tombstones

    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Servers")
    db01 = laptop.create_entry(folder, "db01", [{"key": "password", "value": "old", "sensitive": True}])
    gone = laptop.create_entry(folder, "gone", [{"key": "k", "value": "v"}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    client = _client(laptop, url)
    client.pull()
    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)
    phone.delete_entry(gone)
    assert _client(phone, url).push()["conflicts"] == []
    phone.lock()
    _gc_tombstones(db)
    laptop.create_entry(folder, "db02", [{"key": "password", "value": "new", "sensitive": True}])
    other = laptop.create_node("Offline")
    laptop.create_entry(other, "vpn", [{"key": "password", "value": "vpn", "sensitive": True}])
    laptop.update_entry(db01, fields=[{"key": "password", "value": "edited", "sensitive": True}])
    floor = db._storage["commit_counter"][0]["gc_floor_seq"]
    assert 0 < int(laptop.db.get_meta("last_known_commit_seq") or "0") < floor

    pulled = client.pull()

    assert not pulled.get("rollback_warning"), pulled
    assert laptop.db.get_meta(SERVER_ROLLBACK_META) is None
    assert client.push()["accepted"]
    _assert_all_there(laptop)
    assert pending_states.still_not_served(laptop.db) == [gone]
    laptop.delete_entry(gone)
    assert client.push()["conflicts"] == []
    assert pending_states.still_not_served(laptop.db) == []
    assert "gone" not in {e["name"] for n in laptop.list_nodes() for e in laptop.list_entries(n["id"])}
    laptop.lock()
    tablet = _vault(tmp_path / "tablet", "admin")
    cli._server_connect_flow(url, tablet, PASSWORD)
    _assert_all_there(tablet)
    tablet.lock()


def test_the_cli_fails_on_a_rollback_and_a_full_resync_needs_the_password(
    server, tmp_path, monkeypatch,  # noqa: F811
):
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    backup = copy.deepcopy(db._storage)
    _add(laptop, "lost")
    _client(laptop, url).push()
    _restore(db, backup)
    phone_client = _client(phone, url)
    for name in ("p1", "p2", "p3"):
        _add(phone, name)
        phone_client.push()
    _add(laptop, "x")
    laptop.lock()
    phone.lock()
    _cli_env(tmp_path / "laptop", monkeypatch)

    def run(args, extra=""):
        return CliRunner().invoke(cli.main, args, input=f"{PASSWORD}\n{extra}")

    pushed = run(["push"])
    assert pushed.exit_code == 1 and "ROLLBACK WARNING" in pushed.output, pushed.output
    pulled = run(["pull"])
    assert pulled.exit_code == 1, pulled.output
    status = run(["status"]).output
    assert "or an attack" in status, status
    assert "Not while the server went back (see above): 'sezam push' sends them." in status, status

    refused = run(["pull", "--full-resync", "--yes"], "not the password\n")
    assert refused.exit_code == 1 and "Wrong password" in refused.output, refused.output
    assert "or an attack" in refused.output
    assert "server went back" in run(["status"]).output

    done = run(["pull", "--full-resync", "--yes"], f"{PASSWORD}\n")
    assert done.exit_code == 0, done.output
    assert "server went back" not in run(["status"]).output
