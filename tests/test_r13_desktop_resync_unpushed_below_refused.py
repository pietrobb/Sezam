"""web-p7 review 8 B2 (real server): the two guards of the full resync's
put-back (drop_refused.put_back_for_resync) that no test pinned. Each one
stops an item vanishing from the member's device.

The team of tests/test_r13_web_refused_copies_apart.py: Alice (Fin write)
has S2 in Fin and x2 'a1' in it. Her edit of x2 is never pushed, so no push
conflict notes it (BELOW_REFUSED_CONFLICTS_META is empty), and then she runs
a full resync. The edit is in the saved file (rule b); x2 must stay 'a1'.

* x2 in place: Carol (Fin read) re-signs x2 in place, S2 honest. The pull
  refuses that copy (REFUSED_COPIES_META), so the row is put back for being
  a change of a refused copy of its own (review 8's AH1: without
  ``in refused`` x2 was gone from the device);
* S2 forged: Carol and the server forge S2 into Ops; x2 is below the
  refused folder (_refused_folder_held_above; review 8's AH2: without it
  x2 was gone from the device).

Each ends with x2 shown 'a1', nothing queued, no conflict, two clean syncs,
and nothing of Alice's edit on the server (in place, her own confirmed copy
'a1' goes back over Carol's, as R16-N8 sends it; the admin reads 'a1').
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_desktop_member_drops_refused_change import _forge_all
from tests.test_r13_phone_keep_below_refused_review3 import _alice_folder, _forge_in_place
from tests.test_r13_web_rebase_over_a_forged_move import _reads
from tests.test_r13_web_refused_copies_apart import _team
from tests.test_rekey_rebase_review8 import _server_object

assert PASSWORD


@pytest.mark.parametrize("which", ["x2_in_place", "s2_forged"])
def test_a_full_resync_puts_back_an_unpushed_change_of_a_refused_copy(server, tmp_path, which):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    s2, x2 = _alice_folder(t, url)
    alice = t["alice"]
    desk = _client(alice, url)
    desk.pull()
    if which == "s2_forged":
        _forge_all(db, t, s2, x2, True)
    else:
        _forge_in_place(db, t, x2, s2)
    desk.pull()
    assert [f["value"] for f in alice.read_entry(x2)["fields"]] == ["a1"]
    alice.update_entry(x2, fields=[{"key": "password", "value": "alice-desk", "sensitive": True}])
    before = {i: (_server_object(db, i)["version"], _server_object(db, i)["payload_hash"]) for i in (s2, x2)}
    res = desk.full_resync(confirmed=True, dirty_export_path=tmp_path / "unsent.db")
    assert Path(res["saved_to"]).is_file()
    for _ in range(2):
        refused = [c for c in desk.push()["conflicts"] if c.get("error") != "admin only"]
        assert refused == [], refused
        desk.pull()
        assert desk.get_pull_conflicts() == []
        assert not alice.db.fetchall("SELECT object_id FROM outbox WHERE kind = 'write'")
    assert alice.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (s2,))[0] == t["fin"]
    assert [f["value"] for f in alice.read_entry(x2)["fields"]] == ["a1"]
    now = {i: (_server_object(db, i)["version"], _server_object(db, i)["payload_hash"]) for i in (s2, x2)}
    if which == "s2_forged":
        assert now == before  # nothing sent below the refused S2
    else:  # her own confirmed copy goes back over Carol's (R16-N8): 'a1', not the edit
        assert now[s2] == before[s2] and now[x2][0] == before[x2][0] + 1
        assert _reads(t["laptop"], url, x2) == "a1"
    assert _reads(t["bob"], url, x2) != "alice-desk"
