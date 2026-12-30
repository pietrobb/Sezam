"""What I typed for myself alone goes out under the key of the folder it lies in
now, and nobody but the sender gives it another key (review B of package 3.2).

B1: a folder made on the page or the phone has no key of its own; what is in it
lies under the key of the folder above. My other device moved it, and what I had
typed went out under the key of the folder it had left (SendKeys._private).
B2: a folder move the server refuses as crossed goes back, and it took what I had
typed in the folder meanwhile to that folder's readers (reseal_moved_subtree).
"""
from __future__ import annotations

import pytest

from sezam.vault import key_store
from sezam.vault.misplaced import header_key
from tests.test_integration_client_server import _client, _share_with_logged_member, server  # noqa: F401
from tests.test_only_the_sender_gives_the_key import (  # noqa: F401
    _held, _opened, _parts, _typed, _unsent, _value, requests, team,
)
from tests.test_r13_r2_launder import _new_desktop

TEXT = "for me alone"


def shown(vault, item):
    """What the device shows of the item; None: nothing."""
    row = vault.db.fetchone("SELECT node_id, is_deleted FROM entries WHERE id = ?", (item,))
    if row is None or row["is_deleted"]:
        return None
    try:
        return _value(vault, item) if item in {e["id"] for e in vault.list_entries(row["node_id"])} else None
    except Exception:  # noqa: BLE001 - shut is not shown
        return None


def readers(sent, **vaults):
    """Who opens TEXT in what was sent, with any key he ever held."""
    return sorted(
        name for name, vault in vaults.items()
        if any(TEXT.encode() in _opened(obj, raw) for obj in sent
               for held in vault.db.fetchall("SELECT DISTINCT id FROM key_store")
               for raw in key_store.kept_keys(vault.dek_mgr, held["id"])))


@pytest.mark.parametrize("above, shared", [
    ("Mine", "the folder it was in"), ("Mine", "the folder it is in"), ("the top", "the folder it is in"),
    ("Mine, in a folder named here", "the folder it was in"),
])
def test_what_is_typed_in_a_folder_without_a_key_goes_under_the_key_of_where_it_is_now(team, above, shared):  # noqa: F811
    """I type in Plain, and on my other desktop I move it into Other. Then one of the two folders is shared."""
    t = team
    plain = t.admin.create_node("Plain", parent_id=None if above == "the top" else t.mine, create_dek=False)
    other, within = t.admin.create_node("Other"), plain
    if "named here" in above:
        within = t.admin.create_node("Inner", parent_id=plain, create_dek=False)
    p = t.admin.create_entry(within, "p", _typed("p1"))
    assert t.client.push()["conflicts"] == []
    t.second_client.pull()
    t.admin.update_entry(p, fields=_typed(TEXT))
    if "named here" in above:
        t.admin.rename_node(within, "Inner, for me alone")
    t.second.move_node(plain, other)
    assert t.second_client.push()["conflicts"] == []
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    for item in {p, within}:
        assert header_key(_parts(_held(t.admin, t.url, item))[0][0]) == t.key(t.admin, other)[0]

    t.second_client.pull()
    _share_with_logged_member(
        t.url, t.second, t.carol_id, t.mine if shared == "the folder it was in" else other, "read")
    t.second_client.push(), t.client.push(), _client(t.carol, t.url).pull()
    third, _third_client = _new_desktop(t.url, t.tmp_path, "third")
    try:
        assert [shown(v, p) for v in (t.admin, t.second, third)] == [TEXT] * 3
    finally:
        third.lock()
    his = shared == "the folder it is in"
    assert shown(t.carol, p) == (TEXT if his else None)
    # On the server. (A folder's key opens what was once sent under it: SPEC.md, section 9.)
    assert readers([_held(t.admin, t.url, i) for i in (p, within)], carol=t.carol) == (["carol"] if his else [])


@pytest.mark.parametrize("server_lies", [True, False])
def test_a_crossed_move_that_goes_back_leaves_what_i_typed_there_to_me(team, requests, server_lies):  # noqa: F811
    """I take Sub out of the shared Ops into my own folder and type in it. The server says 'crossed': it lies, or my
    other desktop put my folder into Sub meanwhile."""
    t = team
    box = t.admin.create_node("Box", parent_id=t.mine)
    assert t.client.push()["conflicts"] == []
    t.second_client.pull()
    if server_lies:
        stored, real, lied = _held(t.admin, t.url, t.sub), t.client._request, []

        def lying(method, path, body=None, *a, **k):
            if (method, path) == ("POST", "/api/sync") and not lied and any(o["id"] == t.sub for o in body["objects"]):
                lied.append(1)
                return {"accepted": [], "conflicts": [{
                    "id": t.sub, "error": "crossed", "code": "folder_move_cycle", "stored_object": stored}]}
            return real(method, path, body, *a, **k)

        t.client._request = lying
    else:
        t.second.move_node(box, t.sub)
        assert t.second_client.push()["conflicts"] == []
    t.admin.move_node(t.sub, box)
    secret = t.admin.create_entry(t.sub, "secret", _typed(TEXT))
    requests.clear()

    waits = t.client.push().get("reseal_waits") or {}
    t.client.pull(), t.client.push()
    assert readers(requests, bob=t.bob, carol=t.carol) == [] and secret in waits
    # It is there, readable and named, and goes where I put it.
    assert shown(t.admin, secret) == TEXT and secret in _unsent(t.admin)
    t.admin.move_entry(secret, t.mine)
    assert t.client.push()["conflicts"] == [] and secret not in _unsent(t.admin)
    t.second_client.pull()
    assert shown(t.second, secret) == TEXT and readers(requests, bob=t.bob, carol=t.carol) == []


def test_what_i_typed_in_a_folder_goes_where_i_move_it(team, requests):  # noqa: F811
    """Whoever moves a folder himself says who reads what he typed in it. I take Box from Mine to Other, and only
    then my other desktop gives Mine to Carol: she gets nothing, and nothing waits for me to move it once more."""
    t = team
    box, other = t.admin.create_node("Box", parent_id=t.mine, create_dek=False), t.admin.create_node("Other")
    item = t.admin.create_entry(box, "i", _typed("v1"))
    assert t.client.push()["conflicts"] == []
    t.admin.update_entry(item, fields=_typed(TEXT))
    t.admin.move_node(box, other)
    t.second_client.pull()
    _share_with_logged_member(t.url, t.second, t.carol_id, t.mine, "read")
    t.client.pull()
    requests.clear()
    result = t.client.push()
    assert result["conflicts"] == [] and "reseal_waits" not in result and _unsent(t.admin) == set()
    t.carols = _client(t.carol, t.url)
    t.carols.pull()
    assert readers(requests, me=t.admin, carol=t.carol) == ["me"]
    t.second_client.pull()
    assert shown(t.second, item) == TEXT


def test_an_item_with_a_key_of_its_own_keeps_it(team, requests):  # noqa: F811
    t = team
    item = t.admin.create_entry(t.mine, "tier 2", _typed("v1"), tier=2)
    assert t.client.push()["conflicts"] == []
    own = header_key(_parts(_held(t.admin, t.url, item))[0][0])
    t.admin.update_entry(item, fields=_typed(TEXT))
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    assert header_key(_parts(_held(t.admin, t.url, item))[0][0]) == own != t.key(t.admin, t.mine)[0]
    t.second_client.pull()
    assert shown(t.second, item) == TEXT
