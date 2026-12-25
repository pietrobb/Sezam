"""R13 r2-launder, review 3: a moved team folder, and what the server would refuse.

- B1 (red on 481bb30): after the forged and signed move, y waits inside Ops
  under Fin's key. The admin moved Ops itself, or a folder of his own above
  it: y went out under Ops's key and Bob read it. So did what waits there on
  purpose (x and the admin's own s, restored). Found too: the laptop's pull did
  the same without a step of its admin when both moves came with one pull.
- B2 (red on 481bb30): a re-key is one batch, refused whole for one object.
  Copies out of another folder's tree can be ones the server never takes back:
  too large, too deep, inside itself, in another account's tree. In the batch,
  no member was ever removed again. The re-key leaves them out (plan D5); they
  come home one by one after it, as soon as the server takes them, and what it
  refuses stays where it is; what is in a folder that stays still comes home.
"""

from __future__ import annotations

import json

import pytest

from sezam import teamlog
from sezam.vault import revocation, trash
from sezam.vault.team_log_state import local_team_state
from tests.test_integration_client_server import (  # noqa: F401  (server: fixture)
    _client,
    _logged_member,
    _share_with_logged_member,
    server,
)
from tests.test_r13_r2_launder import _forge_folder, _new_desktop, _page, _signed_by_a_new_device, _team
from tests.test_r13_r2_launder_review1 import _pw, _removed, _sealed, _serve, _with_hr
from tests.test_r13_r2_launder_review2 import _header, _laundered
from tests.test_r13_web_rebase_over_a_forged_move import _key_of, _reads
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)

NAME = json.dumps({"name": "n"}).encode()


def _hers(t, url):
    """Alice's folder Hers in Fin with y; the laptop and Bob hold what is there."""
    hers = t["alice"].create_node("Hers", parent_id=t["fin"])
    y = t["alice"].create_entry(hers, "y", _pw("secret-y"))
    assert y in {done["id"] for done in _client(t["alice"], url).push()["accepted"]}
    return hers, y


# ── B1: a move of the team folder itself ──


@pytest.mark.parametrize("waiting", ["member", "restored", "own"])
@pytest.mark.parametrize("how", ["ops_itself", "folder_above", "above_into_hr"])
def test_a_moved_team_folder_gives_its_readers_nothing_that_waits_in_it(server, tmp_path, how, waiting):  # noqa: F811
    """Ops keeps its readers in each move, so the admin named no new ones.
    Red on 481bb30: Bob reads 'secret-y', 'v1' and 'own'. The way out stays:
    the folder moved back where it belongs, all is synced and read there."""
    url, db = server
    t = _team(url, tmp_path, carol_in_fin=False)
    lap, client = t["laptop"], _client(t["laptop"], url)
    dept, tidy = lap.create_node("Dept"), lap.create_node("Tidy")
    if how == "above_into_hr":  # a team folder: the move changes where Dept is, not where y is
        _with_hr(t, url)
        tidy = t["hr"]
    if how != "ops_itself":
        lap.move_node(t["ops"], dept)
    folder, item, value = {"restored": (t["sub"], t["x"], "v1"), "own": (t["mine"], t["s"], "own")}.get(
        waiting) or (*_hers(t, url), "secret-y")
    if waiting != "member":
        lap.delete_entry(item)
    client.push()
    client.pull()
    _forge_folder(db, t, folder)
    _signed_by_a_new_device(db, t, url, tmp_path, folder)
    client.pull()
    if waiting != "member":
        trash.restore_entry(lap, item)
    client.push()
    client.pull()
    ops = _key_of(lap, t["ops"])
    assert _header(db, item) != ops
    lap.move_node(t["ops"] if how == "ops_itself" else dept, tidy)
    client.push()
    client.pull()
    assert _header(db, item) != ops
    assert _reads(t["bob"], url, item).startswith("<")
    assert lap.get_field_value(item, "password") == value
    lap.move_node(folder, lap.db.get_meta("root_node_id") if waiting == "own" else t["fin"])
    assert client.push()["conflicts"] == []
    client.pull()
    assert not lap.db.fetchall("SELECT * FROM outbox")
    assert _reads(_new_desktop(url, tmp_path, "next")[0], url, item) == value
    assert (_reads(t["alice"], url, item) == value) is (waiting != "own")
    assert _reads(t["bob"], url, item).startswith("<")


def test_a_pull_of_both_moves_gives_the_readers_of_ops_nothing(server, tmp_path):  # noqa: F811
    """Found with B1, without a step of the laptop's admin. His new device
    signed the forged move of Sub and moved Ops into a folder of his own; the
    laptop gets both with one pull and follows the move of Ops first. Judged
    by where Ops went, in no team folder, Sub's items took Ops's key. Red on
    481bb30: Bob reads 'v1'."""
    url, db = server
    t = _team(url, tmp_path, carol_in_fin=False)
    lap, client = t["laptop"], _client(t["laptop"], url)
    tidy = lap.create_node("Tidy")
    client.push()
    _forge_folder(db, t, t["sub"])
    vault, new = _new_desktop(url, tmp_path)
    vault.move_node(t["ops"], tidy)
    assert new.push()["conflicts"] == []
    vault.rename_node(t["sub"], "Renamed")
    assert new.push()["conflicts"] == []
    client.pull()
    assert client.push()["conflicts"] == []
    assert _reads(t["bob"], url, t["x"]).startswith("<")
    assert _reads(t["alice"], url, t["x"]) == "v1"
    assert _header(db, t["x"]) == _key_of(lap, t["fin"])


# ── B2: what the server would refuse of a copy taken along ──


def _y_in_ops(db, t, url, value="b"):
    """An item of Alice's under Fin's key that the server has in Ops."""
    y = t["alice"].create_entry(t["fin"], "y", _pw("a"))
    _client(t["alice"], url).push()
    _serve(db, t, y, "alice", t["ops"], 9, _item(t, y, 9, value))
    return y


def _item(t, item, version, value):
    return _sealed(t, item, _key_of(t["laptop"], t["fin"]), version, NAME, json.dumps({"fields": _pw(value)}).encode())


def _folder_in_ops(db, t, url):
    """A folder of Alice's under Fin's key with y in it, that the server has in Ops."""
    top = t["alice"].create_node("Top", parent_id=t["fin"])
    y = t["alice"].create_entry(top, "y", _pw("b"))
    _client(t["alice"], url).push()
    _serve(db, t, top, "alice", t["ops"], 5, _sealed(t, top, _key_of(t["laptop"], t["fin"]), 5, NAME))
    return top, y


def _elsewhere(db, t, folder, parent, signer):
    """The server's row of ``folder`` as it was, but below ``parent`` in the
    name of a member who may not move it: every client refuses it."""
    row = _server_object(db, folder)
    _serve(db, t, folder, signer, parent, row["version"] + 1, bytes(row["payload"]))


def _carols_folders(t, url, count):
    folders = []
    for _ in range(count):
        folders.append(t["carol"].create_node("j", parent_id=folders[-1] if folders else t["ops"]))
    _client(t["carol"], url).push()
    return folders


def _never_taken(db, t, url, what, device):
    """(ids that stay where the server has them, items that come into Fin or below it)."""
    alice, fin = t["alice"], _key_of(t["laptop"], t["fin"])
    if what == "size":
        return [_y_in_ops(db, t, url, "A" * (1100 * 1024))], []
    if what == "size_sealed_again":  # stored under the limit with hardly any padding, or as numbers written short
        y = _y_in_ops(db, t, url)
        fields = b'{"fields": [{"key": "k", "value": [' + b", ".join([b"1e20"] * 100_000) + b"]}]}"
        _serve(db, t, y, "alice", t["ops"], 9, _sealed(t, y, fin, 9, NAME, fields))
        return [y], []
    if what == "chain":  # Fin four folders down
        _fin_down(t, url)
        chain = [alice.create_node("n", parent_id=t["fin"]) for _ in range(59)]
        y = alice.create_entry(chain[0], "y", _pw("b"))
        _client(alice, url).push()
        for i, node in enumerate(chain):
            _serve(db, t, node, "alice", chain[i - 1] if i else t["ops"], 5, _sealed(t, node, fin, 5, NAME))
        _serve(db, t, y, "alice", chain[-1], 9, _item(t, y, 9, "b"))
        return [], [chain[1], chain[0], y]  # the first is refused with all below it, and comes after that
    if what == "served_chain":  # what is below it is Carol's, and no device takes it
        top, y = _folder_in_ops(db, t, url)
        folders = _carols_folders(t, url, 62)
        _elsewhere(db, t, folders[0], top, "carol")
        return [top], [y]
    if what == "inside_itself":
        top, y = _folder_in_ops(db, t, url)
        _elsewhere(db, t, t["fin"], top, "alice")
        # A desktop's re-key writes Fin's own row back too; the page's does not.
        return ([top], [y]) if device == "web" else ([], [top, y])
    if what == "fin_deep":
        y = _y_in_ops(db, t, url)
        _elsewhere(db, t, t["fin"], _carols_folders(t, url, 61)[-1], "carol")
        return ([y], []) if device == "web" else ([], [y])
    assert what == "other_tree"
    y = _y_in_ops(db, t, url)
    _ops_in_alices_tree(db, t, url)
    return [y], []


def _fin_down(t, url):
    lap = t["laptop"]
    lap.move_node(t["fin"], lap.create_node("C", parent_id=lap.create_node("B", parent_id=lap.create_node("A"))))
    assert _client(lap, url).push()["conflicts"] == []


def _ops_in_alices_tree(db, t, url):
    root = t["alice"].create_personal_folder("Hers alone")
    _client(t["alice"], url).push()
    _elsewhere(db, t, t["ops"], root, "alice")


def _remove(t, url, tmp_path, device, member, tab=None, vault=None):
    if tab is not None:
        assert tab.do("revoke", user_id=t[f"{member}_id"])["error"] is None
        return
    client = _client(vault, url)
    client.pull()
    assert revocation.revoke_member(vault, client, t[f"{member}_id"]) >= 1
    assert client.push()["conflicts"] == []


@pytest.mark.parametrize("what,device", [
    (what, device)
    for what in ("size", "size_sealed_again", "chain", "served_chain", "inside_itself", "fin_deep", "other_tree")
    for device in ("web", "laptop", "new_desktop")
    # A new device does not know a Fin the server has elsewhere; one that held it does.
    if not (what in ("inside_itself", "fin_deep") and device == "new_desktop")
    # The desktop seals the bytes it opened again as they are.
    and not (what == "size_sealed_again" and device != "web")
])
def test_what_the_server_would_refuse_stops_no_removal(server, tmp_path, caplog, what, device):  # noqa: F811
    """Red on 481bb30: 'sync.object_too_large', 'Atomic batch conflict' or a 422
    on every try, and the member stays. What the server refuses is left where
    it is and named in the log; what it takes comes home, where Alice reads it."""
    url, db = server
    t = _team(url, tmp_path)
    t["dave_id"], t["dave"] = _logged_member(url, tmp_path, t["laptop"], "dave", keep=True)
    _share_with_logged_member(url, t["laptop"], t["dave_id"], t["fin"], "read")
    tab = _page(url, tmp_path) if device == "web" and what in ("inside_itself", "fin_deep") else None
    old = _key_of(t["laptop"], t["fin"])
    honest = {i: dict(_server_object(db, i)) for i in (t["fin"], t["ops"])}
    try:
        stays, comes = _never_taken(db, t, url, what, device)
        if tab is not None:
            tab.do("refresh")
        elif device == "web":
            tab = _page(url, tmp_path)
        vault = None if tab else t["laptop"] if device == "laptop" else _new_desktop(url, tmp_path)[0]
        before = {i: _server_object(db, i)["parent_ref"] for i in stays}
        _remove(t, url, tmp_path, device, "dave", tab, vault)
    finally:
        if tab is not None:
            tab.kill()
    for object_id in stays:
        assert _server_object(db, object_id)["parent_ref"] == before[object_id]
        if vault and what != "other_tree":  # there Ops itself is refused, so y is nowhere on the device
            assert _named(caplog, object_id)
    for object_id in comes:
        assert _header(db, object_id) == _new_key(t, url)
    if comes:
        assert _reads(t["alice"], url, comes[-1]) in ("b", "a")
    _tells_the_truth(db, t, honest)
    _client(t["laptop"], url).pull()
    _removed(t, url, "dave", old)


def _tells_the_truth(db, t, honest):
    """The server stops lying about its folders ``honest`` and serves the real rows."""
    counter = db._storage["commit_counter"][0]
    for folder, row in honest.items():
        if _server_object(db, folder)["signature_user_id"] != t["admin_id"]:
            _server_object(db, folder).update(row, commit_seq=counter["next_seq"])
            counter["next_seq"] += 1


def _new_key(t, url):
    _client(t["laptop"], url).pull()
    return teamlog.current_key(local_team_state(t["laptop"].db), t["fin"])



def _named(caplog, object_id):
    return any(object_id in m and "where it is" in m for m in caplog.messages)


@pytest.mark.parametrize("device", ["web", "laptop"])
@pytest.mark.parametrize("what", ["chain", "inside_itself", "fin_deep", "other_tree", "count"])
def test_what_is_held_here_and_the_server_would_refuse_stops_no_removal(  # noqa: F811
        server, tmp_path, caplog, what, device):  # noqa: F811
    """The same of what a device that knew Hers before holds inside Ops now:
    Hers/Deep/.../y, still under Fin's key. Red on 481bb30: the server or the
    device refuses the batch on every try. Once the server stops lying, the
    laptop's admin moves Hers back and Alice reads y."""
    url, db = server
    t = _team(url, tmp_path)
    lap, client = t["laptop"], _client(t["laptop"], url)
    t["dave_id"], t["dave"] = _logged_member(url, tmp_path, lap, "dave", keep=True)
    _share_with_logged_member(url, lap, t["dave_id"], t["fin"], "read")
    hers = deep = t["alice"].create_node("Hers", parent_id=t["fin"])
    chain = []
    for _ in range({"chain": 59, "inside_itself": 1}.get(what, 0)):
        chain.append(deep := t["alice"].create_node("d", parent_id=deep))
    y = t["alice"].create_entry(deep, "y", _pw("y"))
    # More than one sync sends (bring_home.MAX_HOME, the page's own 100).
    many = [t["alice"].create_entry(deep, "m", _pw("m")) for _ in range(150 if what == "count" else 0)]
    _client(t["alice"], url).push()
    client.pull()
    tab = _page(url, tmp_path) if device == "web" else None
    old = _key_of(lap, t["fin"])
    honest = {i: dict(_server_object(db, i)) for i in (t["fin"], t["ops"])}
    try:
        _forge_folder(db, t, hers)
        _signed_by_a_new_device(db, t, url, tmp_path, hers)
        client.pull()  # both know the signed move before the server lies again
        if tab:
            tab.do("refresh")
        if what == "chain":
            _fin_down(t, url)
        elif what == "inside_itself":
            _elsewhere(db, t, t["fin"], deep, "alice")
        elif what == "fin_deep":
            _elsewhere(db, t, t["fin"], _carols_folders(t, url, 61)[-1], "carol")
        elif what == "other_tree":
            _ops_in_alices_tree(db, t, url)
        if tab:
            tab.do("refresh")
        _remove(t, url, tmp_path, device, "dave", tab, None if tab else lap)
        if tab:  # what one refresh does not send, the next one does
            assert tab.do("refresh")["error"] is None
    finally:
        if tab:
            tab.kill()
    # As in the test above; the batch never held any of them (plan D5).
    stays = [chain[-1] if chain else y] if what == "other_tree" or device == "web" and what in (
        "inside_itself", "fin_deep") else []
    comes = [i for i in [*chain, y, *many] if i not in stays]
    for object_id in stays:
        assert _header(db, object_id) == old
        assert tab or _named(caplog, object_id)
    for object_id in comes:
        assert _header(db, object_id) == _new_key(t, url)
    _tells_the_truth(db, t, honest)
    client.pull()
    _removed(t, url, "dave", old)
    if stays:
        lap.move_node(hers, t["fin"])
        assert client.push()["conflicts"] == []
    assert _reads(t["alice"], url, y).startswith("y")
    assert _reads(t["bob"], url, y).startswith("<")


@pytest.mark.parametrize("device", ["web", "laptop"])
def test_an_item_under_the_id_of_a_folder_held_here_is_left_alone(server, tmp_path, device):  # noqa: F811
    """Alice and the server show the admin's own folder Mine as an item of
    hers in Ops, once. The server refuses another type for an id it has:
    taken along, it stopped every removal ('object_type is immutable')."""
    url, db = server
    t = _team(url, tmp_path)
    lap, client, mine = t["laptop"], _client(t["laptop"], url), t["mine"]
    client.pull()
    tab = _page(url, tmp_path) if device == "web" else None
    old, row = _key_of(lap, t["fin"]), _server_object(db, mine)
    honest = dict(row)
    try:
        row["object_type"] = "entry"
        _serve(db, t, mine, "alice", t["ops"], 7, _item(t, mine, 7, "b"))
        if tab:
            tab.do("refresh")
        else:
            client.pull()
        row.update(honest)  # not served again
        _remove(t, url, tmp_path, device, "carol", tab, None if tab else lap)
    finally:
        if tab:
            tab.kill()
    assert _server_object(db, mine)["object_type"] == "node"
    _removed(t, url, "carol", old)
    assert lap.get_field_value(t["s"], "password") == "own"


def test_a_write_policy_the_server_made_up_stops_no_removal_on_the_page(server, tmp_path):  # noqa: F811
    """The write policy is the server's word, unsigned, and the page sends it
    back with every item it seals again. Red on 481bb30 and bfc33ec: one the
    server's own schema does not know was a 422 for the whole re-key."""
    url, db = server
    t = _team(url, tmp_path)
    old = _key_of(t["laptop"], t["fin"])
    y = _y_in_ops(db, t, url)
    for item in (y, t["x"]):
        _server_object(db, item)["write_policy"] = "everyone"
    tab = _page(url, tmp_path)
    try:
        _remove(t, url, tmp_path, "web", "carol", tab)
    finally:
        tab.kill()
    assert _header(db, y) == _header(db, t["x"]) == _new_key(t, url)
    _removed(t, url, "carol", old)


@pytest.mark.parametrize("device", ["new_tab", "new_desktop"])
def test_a_chain_the_device_holds_flat_comes_back_at_once(server, tmp_path, device):  # noqa: F811
    """Older, red on bfc33ec too: the laptop holds sixty
    folders of Alice's side by side in Fin, the server one below the other in
    Ops. Its re-key holds them, they are Fin's own there, and the server
    refuses it (too deep: plan D5 item 3, the package rekey-net). A new tab or
    a new device is the way out."""
    url, db = server
    t = _team(url, tmp_path)
    lap, client, alice = t["laptop"], _client(t["laptop"], url), t["alice"]
    old = _key_of(lap, t["fin"])
    chain = [alice.create_node("n", parent_id=t["fin"]) for _ in range(60)]
    y = alice.create_entry(chain[0], "y", _pw("y"))
    _client(alice, url).push()
    client.pull()
    _fin_down(t, url)
    for i, node in enumerate(chain):
        _serve(db, t, node, "alice", chain[i - 1] if i else t["ops"], 5, _sealed(t, node, old, 5, NAME))
    tab = _page(url, tmp_path) if device == "new_tab" else None
    try:
        _remove(t, url, tmp_path, device, "carol", tab,
                None if tab else _new_desktop(url, tmp_path)[0])
    finally:
        if tab:
            tab.kill()
    _removed(t, url, "carol", old)
    assert _reads(alice, url, y) == "y"


def _a_branch_too_deep_below_a_deep_folder(t, url, monkeypatch):
    """Sub with 58 folders below it one in the other, and a folder six below
    Fin; the laptop, as an older app, does not check the depth of a move."""
    lap, client, branch, deep = t["laptop"], _client(t["laptop"], url), [t["sub"]], [t["fin"]]
    for _ in range(58):
        branch.append(lap.create_node("d", parent_id=branch[-1]))
    for _ in range(6):
        deep.append(lap.create_node("e", parent_id=deep[-1]))
    assert client.push()["conflicts"] == []
    monkeypatch.setattr(lap, "_require_within_depth", lambda *_args: None)
    return lap, client, branch, deep[-1]


def test_a_push_in_parts_counts_a_folder_that_may_stay_behind(server, tmp_path, monkeypatch):  # noqa: F811
    """An ordinary push lands object by object: the folder it takes out of
    Sub is refused (another device named it anew) and stays there, so Sub
    may not go where both are too deep."""
    url, db = server
    t = _team(url, tmp_path)
    lap, client, branch, deep = _a_branch_too_deep_below_a_deep_folder(t, url, monkeypatch)
    other, others = _new_desktop(url, tmp_path)
    other.rename_node(branch[1], "anew")
    assert others.push()["conflicts"] == []
    lap.move_node(branch[1], t["fin"])
    lap.move_node(t["sub"], deep)
    assert {c["id"] for c in client.push()["conflicts"]} == {t["sub"], branch[1]}
    assert _server_object(db, t["sub"])["parent_ref"] == t["fin"]


@pytest.mark.parametrize("device", ["web", "laptop", "new_desktop"])
def test_a_deep_branch_of_ops_hung_into_a_moved_folder_stops_no_removal(  # noqa: F811
        server, tmp_path, device):  # noqa: F811
    """Sub, moved into Ops, has a branch of Carol's in it on the server,
    sixty-two folders deep. The batch brings Sub back into Fin and the branch
    back into Ops, whichever the server judges first. (A device that held none
    of the branch cannot bring it back: ZNAME_OBMEDZENIA; any other removes
    her.)"""
    url, db = server
    t = _team(url, tmp_path)
    lap, client = t["laptop"], _client(t["laptop"], url)
    old = _key_of(lap, t["fin"])
    hers = _carols_folders(t, url, 62)
    if device != "new_desktop":
        client.pull()
    tab = _page(url, tmp_path) if device == "web" else None
    try:
        _forge_folder(db, t, t["sub"])
        _serve(db, t, hers[0], "carol", t["sub"], 2, _sealed(t, hers[0], _key_of(lap, t["ops"]), 2, NAME))
        if tab:
            tab.do("refresh")
        _remove(t, url, tmp_path, device, "carol", tab,
                None if tab else lap if device == "laptop" else _new_desktop(url, tmp_path)[0])
    finally:
        if tab:
            tab.kill()
    _removed(t, url, "carol", old)
    assert _reads(t["alice"], url, t["x"]) == "v1"
    assert _reads(t["bob"], url, t["x"]).startswith("<")


def test_a_change_that_waits_for_a_move_is_told_once(server, tmp_path):  # noqa: F811
    """Not again among what waits for a new key: '0 change(s) wait ...'."""
    url, db = server
    t = _team(url, tmp_path)
    t["laptop"].delete_entry(t["x"])
    _client(t["laptop"], url).push()
    vault, _ = _laundered(db, t, url, tmp_path, "sub")
    trash.restore_entry(vault, t["x"])
    told = [line for _, line in revocation.push_report(vault, {"reseal_waits": {t["x"]: "waits"}})]
    assert len(told) == 1 and "Move it into the folder it belongs to" in told[0], told
    told = [line for _, line in revocation.push_report(vault, {"reseal_waits": {t["x"]: "waits", t["s"]: "waits"}})]
    assert len(told) == 2 and "1 change(s) wait" in told[1], told


def test_a_refused_copy_the_server_took_back_stops_no_removal_on_the_web(server, tmp_path):  # noqa: F811
    """N1: the page built on a copy the server showed it once and no longer
    has, and the server refused the batch ('Atomic batch conflict'). The re-key
    leaves x out; it follows by itself."""
    url, db = server
    t = _team(url, tmp_path)
    old, row = _key_of(t["laptop"], t["fin"]), _server_object(db, t["x"])
    honest = dict(row)
    tab = _page(url, tmp_path)
    try:
        _serve(db, t, t["x"], "alice", t["ops"], 7, _item(t, t["x"], 7, "b"))
        tab.do("refresh")
        row.update(honest)  # not served again
        _remove(t, url, tmp_path, "web", "carol", tab)
    finally:
        tab.kill()
    _removed(t, url, "carol", old)
    assert _reads(t["alice"], url, t["x"]) == "v1"
