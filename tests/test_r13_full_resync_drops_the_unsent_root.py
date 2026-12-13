"""R13 deep run 48930588678 (sa4): a joined device whose first sync is a full resync.

A new device of an account connects while the server has lost the team log the
account's keys pin: the connect's pull is refused, so the device keeps the root
``Vault.create`` gave it (empty, never sent). Its first successful sync is a
full resync. That gave the root mark to the account's root, but kept the
device's own root as a row with its queued write (the rule made for a team
member's own root, SM81) and ended the "joined, not pulled yet" hold: the next
push sent it. The server and every device of the account then held a second
top-level folder 'Root' nobody made, and a new device whose turn it was to pick
the account's root took the lowest id: the empty one, with the whole tree
hidden. A pull adopts the account's root and drops the pristine one
(_adopt_server_root); the full resync now does the same.

Review of that fix: the full resync also chose the root otherwise than a pull.
It took the first top-level node the server served, a pull one this device's
keys open. With a member's own top-level folder served ahead of the account's
root, the mark went to a folder this device cannot open: it listed nothing,
and a later pull kept it so. Both paths now choose with one rule
(personal_root.served_root_to_adopt).
"""

from __future__ import annotations

from sezam import cli
from sezam.vault.crud import Vault
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_team_log_desktop import _confirm_founder
from tests.test_web_queued_change_after_rekey_sm70 import _member


def _top_level(vault) -> list[str]:
    return [row["id"] for row in vault.db.fetchall(
        "SELECT id FROM nodes WHERE parent_id IS NULL AND is_deleted = 0 ORDER BY id")]


def test_full_resync_of_a_joined_device_drops_its_unsent_root(server, tmp_path):  # noqa: F811
    url, db = server
    late = _vault(tmp_path / "late", "admin")  # made first: its own root has the lowest id
    own_root = late.db.get_meta("root_node_id")
    own_key = late.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (own_root,))["dek_id"]
    laptop = _vault(tmp_path / "laptop", "admin")
    laptop.create_node("Ops")
    account_root = laptop.db.get_meta("root_node_id")
    assert own_root < account_root
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    _member(url, tmp_path, laptop, desk)  # the team log
    desk.prepare_key_change()
    proof = laptop.change_password(PASSWORD, PASSWORD, rotate_identity=True)  # the keys pin the log
    proof[:] = b"\x00" * len(proof)
    desk = _client(laptop, url)
    desk.push()
    db._storage["team_log"] = []  # a restore without it

    cli._server_connect_flow(url, late, PASSWORD)  # "Sync zlyhal": the pinned log is not there
    assert late.db.get_meta("server_url") == url
    assert _top_level(late) == [own_root]
    desk.pull()  # an admin device that holds the log puts it back (INV-7)
    assert db._storage["team_log"]

    phone = _client(late, url)
    phone.full_resync(confirmed=True)
    assert late.db.get_meta("root_node_id") == account_root
    assert _top_level(late) == [account_root], "the device's own empty root stays as a second top-level folder"
    assert late.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (own_key,)) is None
    assert own_key not in late.dek_mgr._dek_cache, "the dropped key stays in memory until the vault locks"
    assert [n["name"] for n in late.list_nodes()] == ["Ops"]
    assert phone.push()["conflicts"] == []
    served = sorted(o["id"] for o in db._storage["vault_objects"]
                    if o["object_type"] == "node" and not o.get("parent_ref"))
    assert served == [account_root], "the device's own empty root went up"
    late.create_node("Later")  # under the account's root
    assert phone.push()["conflicts"] == []

    desk.pull()
    assert _top_level(laptop) == [account_root]
    assert sorted(n["name"] for n in laptop.list_nodes()) == ["Later", "Ops"]
    fresh = _vault(tmp_path / "fresh", "admin")
    cli._server_connect_flow(url, fresh, PASSWORD)
    assert fresh.db.get_meta("root_node_id") == account_root
    assert sorted(n["name"] for n in fresh.list_nodes()) == ["Later", "Ops"]
    for vault in (late, laptop, fresh):
        vault.lock()


def test_first_full_resync_takes_the_root_this_device_opens(server, tmp_path):  # noqa: F811
    """A member's own top-level folder is served ahead of the account's root."""
    url, db = server
    late = _vault(tmp_path / "late", "admin")
    own_root = late.db.get_meta("root_node_id")
    laptop = _vault(tmp_path / "laptop", "admin")
    laptop.create_node("Ops")
    account_root = laptop.db.get_meta("root_node_id")
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member_id = _member(url, tmp_path, laptop, desk)
    desk.prepare_key_change()
    proof = laptop.change_password(PASSWORD, PASSWORD, rotate_identity=True)
    proof[:] = b"\x00" * len(proof)
    desk = _client(laptop, url)
    desk.push()
    db._storage["team_log"] = []
    cli._server_connect_flow(url, late, PASSWORD)  # refused: the pinned log is not there
    desk.pull()  # puts the log back
    assert db._storage["team_log"]

    member = Vault(tmp_path / "member")
    member.unlock(PASSWORD)
    member_root = member.db.get_meta("root_node_id")
    desk.append_team_log([("member.add", {
        "user_id": member_id, "signing_pk": bytes(member.keypair.signing_pk).hex(),
        "encryption_pk": bytes(member.keypair.encryption_pk).hex(), "role": "member"})])
    _confirm_founder(laptop, member)
    member_client = _client(member, url)
    member_client.pull()
    assert member_client.push()["conflicts"] == []  # the member's own top-level folder goes up
    desk.pull()
    laptop.rename_node(account_root, "Vault")  # the account's root is committed after it
    assert desk.push()["conflicts"] == []

    def served_tops() -> list[str]:
        tops = sorted((o["commit_seq"], o["id"]) for o in db._storage["vault_objects"]
                      if o["object_type"] == "node" and not o.get("parent_ref"))
        return [i for _, i in tops]

    assert served_tops() == [member_root, account_root]

    phone = _client(late, url)
    phone.full_resync(confirmed=True)
    assert late.db.get_meta("root_node_id") == account_root, "the root mark went to a folder this device cannot open"
    assert [n["name"] for n in late.list_nodes()] == ["Ops"]
    assert own_root not in _top_level(late)
    assert phone.push()["conflicts"] == []
    assert served_tops() == [member_root, account_root], "the device's own empty root went up"
    late.create_node("Later")
    assert phone.push()["conflicts"] == []
    phone.pull()
    assert late.db.get_meta("root_node_id") == account_root
    desk.pull()
    assert sorted(n["name"] for n in laptop.list_nodes()) == ["Later", "Ops"]
    # The member's side is as it was: its own root, and nothing of the account's tree.
    member_client.full_resync(confirmed=True)
    assert member.db.get_meta("root_node_id") == member_root
    assert member.list_nodes() == []
    for vault in (late, laptop, member):
        vault.lock()


def test_the_root_under_the_accounts_own_key_comes_before_one_an_envelope_opens(tmp_path):
    """The order of the shared choice: a root another account shared (its key
    is marked foreign) is the fallback, whatever its id; one whose key is not
    here is no candidate."""
    from sezam.vault.personal_root import served_root_to_adopt

    vault = _vault(tmp_path / "v", "admin")
    own_key = vault.db.fetchone(
        "SELECT dek_id FROM nodes WHERE id = ?", (vault.db.get_meta("root_node_id"),))["dek_id"]
    shared_key = vault.db.fetchone(
        "SELECT dek_id FROM nodes WHERE id = ?", (vault.create_node("Shared"),))["dek_id"]
    assert shared_key != own_key
    rows = [{"id": "0" * 26, "dek_id": shared_key}, {"id": "1" * 26, "dek_id": "7" * 26},
            {"id": "Z" * 26, "dek_id": own_key}]

    def choice() -> str | None:
        row = served_root_to_adopt(vault.db, vault.dek_mgr, list(reversed(rows)))
        return row and row["id"]

    assert choice() == "0" * 26  # both open with this account's key: the lower id
    vault.db.set_meta_json("foreign_dek_ids", [shared_key])
    assert choice() == "Z" * 26
    assert served_root_to_adopt(vault.db, vault.dek_mgr, rows[1:2]) is None
    vault.lock()
