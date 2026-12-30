"""R12-N1 (review 12 of d70aba5), desktop: a list from 0 that leaves out held
objects drops nothing and names them.

The desktop asks for the server's whole list by itself when the server refused
a change of its own and no pull brings the copy it was refused for. The answer
is unsigned. Once, what it did not name went from the device without a word:
items, their history, whole folders, though the server still held them.

Now an object missing from an unsigned list is never a reason to delete it:
the device keeps it as it was and names it in 'sezam status'. Deleted on
another device meanwhile, the user deletes it here too.
(tests/test_marks_stay.py holds the same for what the user sees of it.)
"""

from __future__ import annotations

from click.testing import CliRunner

from sezam import cli
from sezam.vault.crud import Vault
from tests.test_ai_r1_snapshots import _cli_env
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)
from tests.test_r13_x2_push_conflict_no_pull_explains import FROM_ZERO, _leave_out_once, _lists_asked
from tests.three_programs import leaving_out


def _all(vault) -> dict:
    return {
        e["id"]: (n["name"], e["name"]) for n in vault.list_nodes() for e in vault.list_entries(n["id"])
    }


def _password(value):
    return [{"key": "password", "value": value, "sensitive": True}]


def _takes_a_list_from_0_without(url, db, tmp_path):
    """The laptop, after a list from 0 that lacked an item with a history, a
    folder and the item in it."""
    laptop = _vault(tmp_path / "laptop", "admin")
    keep = laptop.create_node("Keep")
    refused = laptop.create_entry(keep, "a", _password("a"))
    hidden = laptop.create_entry(keep, "b", _password("b1"))
    laptop.update_entry(hidden, fields=_password("b2"))
    folder = laptop.create_node("Whole")
    inner = laptop.create_entry(folder, "c", _password("c"))
    cli._server_connect_flow(url, laptop, PASSWORD)
    client = _client(laptop, url)
    client.pull()
    before = _all(laptop), _history(laptop, hidden)

    # The tablet's edit of a never came here, so the laptop's own is refused.
    tablet = _vault(tmp_path / "tablet", "admin")
    cli._server_connect_flow(url, tablet, PASSWORD)
    tablet.update_entry(refused, fields=_password("tablet"))
    assert _client(tablet, url).push()["conflicts"] == []
    _leave_out_once(client, refused)
    client.pull()
    laptop.update_entry(refused, fields=_password("laptop"))
    assert client._push()["conflicts"]
    tablet.create_entry(keep, "t", _password("t"))
    assert _client(tablet, url).push()["accepted"]
    tablet.lock()

    asked = _lists_asked(client)
    with leaving_out(db, {hidden, folder, inner}):
        pulled = client.pull()
    assert FROM_ZERO in asked and not pulled.get("rollback_warning"), (asked, pulled)
    return laptop, client, before, hidden, inner


def _history(vault, entry_id) -> int:
    return vault.db.fetchone(
        "SELECT COUNT(*) AS n FROM entry_history WHERE entry_id = ?", (entry_id,))["n"]


def test_a_list_from_0_without_held_objects_drops_nothing(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, client, (before, history), hidden, inner = _takes_a_list_from_0_without(url, db, tmp_path)
    after = _all(laptop)
    assert set(before) <= set(after), f"dropped: {[before[i] for i in set(before) - set(after)]}"
    assert [laptop.get_field_value(i, "password") for i in (hidden, inner)] == ["b2", "c"]
    assert _history(laptop, hidden) == history > 0

    # Honest again: nothing comes back changed and nothing is lost.
    assert not client.pull().get("rollback_warning")
    assert set(before) <= set(_all(laptop))
    laptop.lock()
    phone = _vault(tmp_path / "phone", "admin")
    cli._server_connect_flow(url, phone, PASSWORD)
    assert {"b", "c"} <= {name for _folder, name in _all(phone).values()}
    phone.lock()


def test_status_names_them_until_the_server_names_them_or_they_are_deleted_here(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    laptop, _client_, _before, hidden, _inner = _takes_a_list_from_0_without(url, db, tmp_path)
    laptop.lock()
    _cli_env(tmp_path / "laptop", monkeypatch)

    def run(args):
        return CliRunner().invoke(cli.main, args, input=f"{PASSWORD}\n")

    status = run(["status"]).output
    assert "not in the server's full list" in status, status
    assert "3 object(s)" in status, status

    again = Vault(tmp_path / "laptop")
    again.unlock(PASSWORD)
    again.delete_entry(hidden)
    _client(again, url).push()
    assert "2 object(s)" in run(["status"]).output

    tablet = Vault(tmp_path / "tablet")
    tablet.unlock(PASSWORD)
    tablet.rename_node(next(n["id"] for n in tablet.list_nodes() if n["name"] == "Whole"), "Whole, renamed")
    _client(tablet, url).push()
    tablet.lock()
    _client(again, url).pull()  # the server sends the folder again
    again.lock()
    assert "1 object(s)" in run(["status"]).output
