"""Goal #443 (review e443cbc R15, INV-3): a retired key vouches only for what
a list of the account's current key names, on the desktop.

Before, the server picked both numbers that bounded a retired key: the
archive's ``retired_seq`` and each object's ``commit_seq``. A device that had
not pinned a bound (a new device, a full resync) took any object the server
signed with a leaked retired key, given a high enough ``retired_seq``.
"""

from __future__ import annotations



from tests.test_archived_key_bound_v4 import _bob_desktop, _forge_envelope, _held_back, _rotated_team
from tests.test_grant_folder_access import team  # noqa: F401
from tests.test_integration_client_server import server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401


def _old_key_entries(db, folder_id: str) -> list[str]:
    return [
        o["id"] for o in db._storage["vault_objects"]
        if o["object_type"] == "entry" and o["parent_ref"] == folder_id and not o["is_deleted"]
    ]


def _holds(vault, entry_ids) -> bool:
    return all(vault.db.fetchone("SELECT 1 FROM entries WHERE id = ?", (i,)) for i in entry_ids)


def test_a_new_device_refuses_what_a_leaked_retired_key_signs_under_any_bound(
    team, monkeypatch, tmp_path  # noqa: F811
):
    url, db, admin_id, bob_id, ops_dek_id, old_signer, old_box_sk = _rotated_team(team, monkeypatch)
    # The server stretches the bound before the member's new desktop saw one.
    [archive] = db._storage["user_key_archives"]
    archive["retired_seq"] = 10**9
    forged = _forge_envelope(db, admin_id, bob_id, ops_dek_id, old_signer, old_box_sk)
    bob, client = _bob_desktop(tmp_path, url)
    try:
        _held_back(bob, client.pull(), forged)
        assert bob.dek_mgr.get_dek_for_node(team[5]["Ops"])[1] != b"\x42" * 32
    finally:
        bob.lock()


def test_what_the_old_key_signed_before_its_rotation_is_vouched_for(
    team, monkeypatch, tmp_path  # noqa: F811
):
    url, db, *_ = _rotated_team(team, monkeypatch)
    old_key_signed = _old_key_entries(db, team[5]["Ops"])
    assert old_key_signed and db._storage["key_vouchers"]
    bob, client = _bob_desktop(tmp_path, url)
    try:
        assert client.pull()["pulled"] > 0
        assert _holds(bob, old_key_signed)
    finally:
        bob.lock()

