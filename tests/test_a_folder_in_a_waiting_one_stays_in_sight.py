"""P, my private folder with Q below it, waits on this desktop: I put it into Box, and my other desktop had put Box
into the shared Ops. Q and what is in it stay in the list of folders on both desktops, while P waits and after it,
and what I type there after that goes out (review 4 of package 3.2)."""

import pytest

from tests.test_integration_client_server import server  # noqa: F401
from tests.test_only_the_sender_gives_the_key import _typed, _unsent, _value, requests, team  # noqa: F401


def _below(vault, folder):
    return [node["name"] for node in vault.list_nodes(folder)]


@pytest.mark.parametrize("own_key", [True, False], ids=["own key", "no own key"])
@pytest.mark.parametrize("then", ["it waits", "put there too", "put into Ops, keep mine", "put into Ops, use theirs"])
def test_what_is_below_a_waiting_folder_stays_in_sight(team, then, own_key):  # noqa: F811
    t = team
    box = t.admin.create_node("Box", parent_id=t.mine)
    p = t.admin.create_node("P", parent_id=t.mine, create_dek=own_key)
    q = t.admin.create_node("Q", parent_id=p, create_dek=False)
    item = t.admin.create_entry(q, "item", _typed("in Q"))
    assert t.client.push()["conflicts"] == []
    t.second_client.pull()
    t.second.move_node(box, t.sub)
    assert t.second_client.push()["conflicts"] == []
    t.admin.move_node(p, box)  # it does not know yet that Box is in Ops
    assert t.client.push()["reseal_waits"].keys() == {p}

    t.second_client.pull()
    assert (_below(t.admin, p), _below(t.second, p)) == (["Q"], ["Q"])
    if then == "it waits":
        return
    t.second.move_node(p, box if then == "put there too" else t.ops)
    assert t.second_client.push()["conflicts"] == []
    t.client.pull()
    asked = [question["id"] for question in t.client.get_pull_conflicts()]
    assert asked == ([] if then == "put there too" else [p])
    for question in asked:
        t.client.resolve_conflict(question, "local" if "mine" in then else "server")
    t.client.push(), t.client.pull()
    assert (_below(t.admin, p), _below(t.second, p), _value(t.admin, item)) == (["Q"], ["Q"], "in Q")
    if "mine" in then:
        return  # P waits on
    typed = [t.admin.create_entry(folder, "typed after", _typed("typed after")) for folder in (p, q)]
    assert t.client.push()["conflicts"] == [] and _unsent(t.admin) == set()
    t.second_client.pull(), t.bobs.pull()
    assert {_value(vault, new) for vault in (t.second, t.bob) for new in typed} == {"typed after"}
