"""R13 deep run 48956113530 (sa0): a folder another device moved keeps no stale key here.

Device A moved a folder below a team folder with a key of its own and sealed
what it held there again (move_node). Device B, which pulled the move, kept the
folder on its former key: the item B had written there before it pulled the
move stayed under that key, and so did every item B wrote there afterwards.
Every other device refused them ('sealed with another folder's team key'), so A
never showed them and a new device would not either. The settle never ended.
"""

from __future__ import annotations

from sezam import cli
from sezam.vault import revocation
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _member


def _titles(vault, folder: str) -> set[str]:
    return {entry["name"] for entry in vault.list_entries(folder)}


def test_a_pulled_move_takes_the_target_key_and_own_items_follow(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    team = laptop.create_node("Team")
    sub = laptop.create_node("Sub", team)  # made by the lone account: a key of its own
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member, team, "write", confirm_fingerprint=lambda _fp: True)
    moved = laptop.create_node("Moved", team)  # in a team folder: its parent's key
    desk.push()
    key = lambda vault, node: vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (node,))["dek_id"]  # noqa: E731
    assert key(laptop, moved) == key(laptop, team) != key(laptop, sub)

    other = _vault(tmp_path / "other", "admin")
    cli._server_connect_flow(url, other, PASSWORD)
    phone = _client(other, url)
    phone.pull()

    laptop.move_node(moved, sub)  # not sent yet
    field = [{"key": "password", "value": "s3cret", "sensitive": True}]
    other.create_entry(moved, "before the move arrived", field)
    phone.push()

    desk.pull()
    desk.push()  # the move
    phone.pull()
    assert key(other, moved) == key(laptop, moved) == key(laptop, sub)
    other.create_entry(moved, "after the move arrived", field)
    phone.push()
    desk.pull()
    assert _titles(laptop, moved) == {"before the move arrived", "after the move arrived"}

    fresh = _vault(tmp_path / "fresh", "admin")
    cli._server_connect_flow(url, fresh, PASSWORD)
    _client(fresh, url).pull()
    assert _titles(fresh, moved) == {"before the move arrived", "after the move arrived"}
    for vault in (laptop, other, fresh):
        vault.lock()
