"""R12-N1 (review 12 of d70aba5), desktop: a list from 0 that leaves out held
objects drops nothing.

R11-P0-4 made a 410 pull from 0, and what the reply did not name of what the
device held went (_drop_collected): items, their history, whole folders. The
reply is unsigned. A server answered 410 and then a list without some items,
and the desktop deleted them without a word, exported nothing and asked for
no password; honest pulls later never brought them back, though the server
still held them. Nothing in that reply proves a delete.

Now an object missing from an unsigned list is never a reason to delete it:
the device keeps it as it was and names it in 'sezam status'. Deleted on
another device meanwhile, the user deletes it here too.
"""

from __future__ import annotations

import contextlib

from click.testing import CliRunner

from sezam import cli
from tests.test_ai_r1_snapshots import _cli_env
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)


def start_lying(db, hide: set):
    """The server answers a device's delta pull with 410 (it claims it
    collected tombstones past the checkpoint) and the pull from 0 with a list
    that leaves ``hide`` out. It still holds them: the returned call serves
    them again."""
    objects = db._storage["vault_objects"]
    counter = db._storage["commit_counter"][0]
    floor = counter.get("gc_floor_seq") or 0
    counter["gc_floor_seq"] = max(o["commit_seq"] for o in objects)
    db._storage["vault_objects"] = [o for o in objects if o["id"] not in hide]

    def honest():
        kept = {o["id"] for o in objects}
        db._storage["vault_objects"] = objects + [
            o for o in db._storage["vault_objects"] if o["id"] not in kept]
        counter["gc_floor_seq"] = floor
    return honest


@contextlib.contextmanager
def lying_server(db, hide: set):
    honest = start_lying(db, hide)
    try:
        yield
    finally:
        honest()


def _all(vault) -> dict:
    return {
        e["id"]: (n["name"], e["name"]) for n in vault.list_nodes() for e in vault.list_entries(n["id"])
    }


def _setup(url, tmp_path):
    laptop = _vault(tmp_path / "laptop", "admin")
    keep = laptop.create_node("Keep")
    laptop.create_entry(keep, "a", [{"key": "password", "value": "a", "sensitive": True}])
    hidden = laptop.create_entry(keep, "b", [{"key": "password", "value": "b1", "sensitive": True}])
    laptop.update_entry(hidden, fields=[{"key": "password", "value": "b2", "sensitive": True}])
    folder = laptop.create_node("Whole")
    inner = laptop.create_entry(folder, "c", [{"key": "password", "value": "c", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    client = _client(laptop, url)
    client.pull()
    # Another device moves the server past the laptop's checkpoint.
    tablet = _vault(tmp_path / "tablet", "admin")
    cli._server_connect_flow(url, tablet, PASSWORD)
    tablet.create_entry(next(n["id"] for n in tablet.list_nodes() if n["name"] == "Keep"), "t",
                        [{"key": "k", "value": "v"}])
    assert _client(tablet, url).push()["accepted"]
    tablet.lock()
    return laptop, client, {hidden, folder, inner}


def test_a_410_and_a_list_without_held_objects_drops_nothing(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, client, hide = _setup(url, tmp_path)
    before = _all(laptop)
    history = laptop.db.fetchone(
        "SELECT COUNT(*) AS n FROM entry_history WHERE entry_id = ?", (sorted(hide)[0],))

    with lying_server(db, hide):
        pulled = client.pull()

    assert not pulled.get("rollback_warning"), pulled
    after = _all(laptop)
    assert set(before) <= set(after), f"dropped: {[before[i] for i in set(before) - set(after)]}"
    for entry_id in set(before) & hide:
        assert laptop.get_field_value(entry_id, "password") in ("b2", "c")
    assert laptop.db.fetchone(
        "SELECT COUNT(*) AS n FROM entry_history WHERE entry_id = ?", (sorted(hide)[0],))["n"] == history["n"]

    # Honest again: nothing comes back changed and nothing is lost.
    assert not client.pull().get("rollback_warning")
    assert set(before) <= set(_all(laptop))
    laptop.lock()
    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)
    assert {"b", "c"} <= {name for _folder, name in _all(phone).values()}
    phone.lock()


def test_status_names_them_and_a_delete_here_settles_it(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    laptop, client, hide = _setup(url, tmp_path)
    with lying_server(db, hide):
        client.pull()
    entry = next(i for i in hide if i in _all(laptop) and _all(laptop)[i][1] == "b")
    laptop.lock()
    _cli_env(tmp_path / "laptop", monkeypatch)

    def run(args):
        return CliRunner().invoke(cli.main, args, input=f"{PASSWORD}\n")

    status = run(["status"]).output
    assert "not in the server's full list" in status, status
    assert "3 object(s)" in status, status

    from sezam.vault.crud import Vault

    again = Vault(tmp_path / "laptop")
    again.unlock(PASSWORD)
    again.delete_entry(entry)
    assert _client(again, url).push()["conflicts"] == []
    again.lock()
    assert "2 object(s)" in run(["status"]).output
