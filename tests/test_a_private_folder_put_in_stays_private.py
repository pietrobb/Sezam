"""What lies in a private folder I put into another one goes to nobody before that folder does (recheck of package 3.2).

The folder itself waits, named: it is sealed for others than who reads where it is now. What is in it is on the
server already, so it counts as nothing typed, and the desktop sealed it for the readers of the shared folder and
sent it. An honest server refuses it ("sealed with another folder's team key"), on every push. A lying one keeps
it, and whoever reads the shared folder opens it (personal_root.reseal_moved_subtree).
"""
from __future__ import annotations

import pytest

from tests.test_integration_client_server import _share_with_logged_member, server  # noqa: F401
from tests.test_only_the_sender_gives_the_key import _held, _typed, _unsent, requests, team  # noqa: F401
from tests.test_typed_text_stays_in_its_area import TEXT, readers, shown


@pytest.mark.parametrize("own_key", [True, False])
@pytest.mark.parametrize("server_lies", [True, False])
@pytest.mark.parametrize("then", ["home", "where it is"])
def test_a_crossed_move_that_goes_back_takes_no_private_folder_along(team, requests, server_lies, own_key, then):  # noqa: F811
    """I take Sub out of the shared Ops into my own Box and put my folder P into it. The server says 'crossed'."""
    t = team
    box = t.admin.create_node("Box", parent_id=t.mine)
    p = t.admin.create_node("P", parent_id=t.mine, create_dek=own_key)
    secret = t.admin.create_entry(p, "secret", _typed(TEXT))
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
    t.admin.move_node(p, t.sub)
    requests.clear()

    said = t.client.push()
    t.client.pull(), t.client.push()
    assert readers(requests, bob=t.bob, carol=t.carol) == []
    assert said["conflicts"] == [] and p in said["reseal_waits"] and p in _unsent(t.admin)
    assert shown(t.admin, secret) == TEXT

    t.admin.move_node(p, t.mine if then == "home" else t.sub)  # I say who reads it
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    t.second_client.pull(), t.bobs.pull()
    assert shown(t.second, secret) == TEXT
    assert shown(t.bob, secret) == (None if then == "home" else TEXT)


@pytest.mark.parametrize("own_key", [True, False])
def test_nor_does_a_folder_shared_meanwhile(team, requests, own_key):  # noqa: F811
    """I put P into my new Box in Mine, while my other desktop, which does not know Box, gives Mine to Carol."""
    t = team
    other = t.admin.create_node("Other")
    p = t.admin.create_node("P", parent_id=other, create_dek=own_key)
    secret = t.admin.create_entry(p, "secret", _typed(TEXT))
    assert t.client.push()["conflicts"] == []
    t.second_client.pull()
    t.admin.move_node(p, t.admin.create_node("Box", parent_id=t.mine))
    _share_with_logged_member(t.url, t.second, t.carol_id, t.mine, "read")
    requests.clear()

    said = t.client.push()
    t.client.pull(), t.client.push()
    assert readers(requests, carol=t.carol) == [] and said["conflicts"] == [] and p in said["reseal_waits"]
    assert shown(t.admin, secret) == TEXT
