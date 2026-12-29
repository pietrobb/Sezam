"""One push is enough for what was typed alone while its folder got a new key.

SPEC.md section 2: "If something merely moved on, the device pulls and builds
it again (three tries)." The pull that ends a round brings the new key, but it
changes nothing in the row, so the push took the next request for the same one
and stopped (review A of package 3.2, B1; sync_send._form).
"""

import pytest

from sezam.vault import revocation
from tests.test_integration_client_server import server  # noqa: F401
from tests.test_only_the_sender_gives_the_key import (  # noqa: F401
    _typed, _unsent, _value, _without_key, requests, team,
)


@pytest.mark.parametrize("what", ["new item", "item moved in", "new folder with an item", "new items"])
def test_what_was_typed_alone_goes_out_in_one_push(team, requests, what):  # noqa: F811
    t = team
    if what == "item moved in":
        item = t.bob.create_entry(t.bob.create_personal_folder("bobs"), "i", _typed("v"))
        assert t.bobs.push()["conflicts"] == []
        t.bob.move_entry(item, t.ops)
    else:
        folder = t.bob.create_node("F", parent_id=t.ops) if what == "new folder with an item" else t.ops
        item = t.bob.create_entry(folder, "i", _typed("v"))
        if what == "new items":
            t.bob.create_entry(folder, "i2", _typed("v2"))
    revocation.revoke_member(t.admin, t.client, t.carol_id)
    requests.clear()

    sent = t.bobs.push()

    assert sent["conflicts"] == [] and "reseal_waits" not in sent
    assert _unsent(t.bob) == set() and [o["id"] for o in requests].count(item) == 2
    t.client.pull()
    assert _value(t.admin, item) == "v"


def test_when_the_new_key_does_not_open_here_the_push_says_who_has_it(team, monkeypatch):  # noqa: F811
    """The server refused the old key, and the pull brought a new one this device cannot use. The answer is
    not 'refused', which nobody can do anything about, but whom to ask."""
    t, back = team, []
    item = t.bob.create_entry(t.ops, "i", _typed("v"))
    old = t.key(t.bob, t.ops)[0]
    revocation.revoke_member(t.admin, t.client, t.carol_id)
    pull = t.bobs.pull

    def without_the_key():
        done = pull()
        if not back and t.key(t.bob, t.ops)[0] != old:
            back.append(_without_key(t.bob, t.key(t.bob, t.ops)[0]))
        return done

    monkeypatch.setattr(t.bobs, "pull", without_the_key)
    said = t.bobs.push()
    assert said["conflicts"] == [] and t.client._user_id in said["reseal_waits"][item]
    assert _unsent(t.bob) == {item} and _value(t.bob, item) == "v"

    back[0]()
    assert t.bobs.push()["conflicts"] == [] and _unsent(t.bob) == set()
