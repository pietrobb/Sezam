"""web-p7 review 9 B1 and B2 (OPERATOR RULE, real server): two guards of the
desktop's drop of a change below a refused copy that no test pinned. Each
one stops a real data loss.

The team and forgery of tests/test_r13_desktop_member_drops_refused_change.py:
Alice (Fin write) has S2 in Fin and x2 'a1' in it; Carol and the server
forge S2's move into Ops (and, but for `only_s2`, x2 under Ops's key).

B1 (review 9 AM1): rekey_trash.resolve_below_refused takes the drop
(drop_change) of a noted change the pull holds a shadow of only for
``keep == "server"``. Path (a) of tests/test_r13_desktop_drop_follows_base.py
(her change kept, refused again, the admin repairs S2 and edits x2), then
'--keep local' of the conflict listed once: without the guard it dropped
her change into a backup file and the admin read 'admin-v2'; nothing told
her. Now it is the regular rebase: her 'alice-desk' goes out, signed by
her, under Fin's key, and the admin reads it.

B2 (review 9 AM7): drop_refused.put_back_for_resync puts a change back to
queued_base.verified_copy (the conflict shadow the pull holds first), not
to the copy held at queue time (copy_of). Here an honest conflict is left
open (shadow 'admin-v2'), then S2 is forged; her edit waits for the answer. Without
it the full resync put x2 back to v1 'a1' while the server held the
admin's honest v2, below the forged S2, so no later pull brought it: no
queue, no conflict, falsely synced and stale for good (review 8 B1's
class). '--keep server' of the same flow is pinned too (its own guard,
DS52 and review 9's AM6).

N2 of review 9 (AM10): the put-back's filter asks verified_copy too, so a
change an older Sezam queued (no copy held) with an open conflict goes back
to the shadow; with copy_of it showed her unsent edit with nothing queued.

N1 of review 9 (triage by D4, not a fix): the full resync below a forged
folder drops the admin's Sub and x from Alice's desktop and later pulls take
the forged move (R6Q, next version). The way back that makes it non-blocking
is pinned here: once the server stops lying (its forgeries stay stored),
'sezam restore' of the copy the resync saved brings Sub back in Fin and x
readable, and Alice ends synced, as the admin's device is, with no help.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sezam.vault import queued_base
from sezam.vault.crud import Vault
from sezam.vault.snapshots import discard_staged, install_staged, stage_file
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_desktop_drop_follows_base import ALICES, _admin_repairs, _drop, _ends_on_the_honest_copy
from tests.test_r13_desktop_member_drops_refused_change import _forge_all
from tests.test_r13_phone_keep_below_refused_review3 import _alice_folder
from tests.test_r13_web_rebase_over_a_forged_move import _key_of, _reads
from tests.test_r13_web_refused_copies_apart import _forge_move, _team
from tests.test_rekey_rebase_review8 import _server_entry_dek, _server_object

assert PASSWORD


@pytest.mark.parametrize("only_s2", [True, False], ids=["only_s2", "x2_forged"])
def test_keep_local_over_the_admins_repair_sends_her_change(server, tmp_path, only_s2):  # noqa: F811
    """B1. Red without ``keep == "server"``: '--keep local' returned the
    saved file of a drop, the server's x2 stayed the admin's, and the
    admin read 'admin-v2'."""
    url, db = server
    t = _team(url, tmp_path)
    s2, x2 = _alice_folder(t, url)
    _client(t["laptop"], url).pull()  # the admin holds S2 and x2 before the forgery
    alice = t["alice"]
    desk = _client(alice, url)
    desk.pull()
    _forge_all(db, t, s2, x2, only_s2)
    desk.pull()
    alice.update_entry(x2, fields=[{"key": "password", "value": "alice-desk", "sensitive": True}])
    desk.push()
    desk.pull()
    desk.resolve_conflict(x2, "local")
    desk.push()
    desk.pull()
    _admin_repairs(t, url, x2)
    assert _server_object(db, s2)["parent_ref"] == t["fin"]
    desk.pull()
    assert [c["id"] for c in desk.get_pull_conflicts()] == [x2]  # once
    repaired = _server_object(db, x2)["version"]
    assert not desk.resolve_conflict(x2, "local")  # the rebase: no drop, no saved file
    for _ in range(2):
        refused = [c for c in desk.push()["conflicts"] if c.get("error") != "admin only"]
        assert refused == [], refused
        desk.pull()
        assert desk.get_pull_conflicts() == []
        assert not alice.db.fetchall("SELECT object_id FROM outbox WHERE kind = 'write'")
    assert alice.get_field_value(x2, "password") == "alice-desk"
    assert [f["value"] for f in alice.read_entry(x2)["fields"]] == ["alice-desk"]
    sent = _server_object(db, x2)
    assert sent["version"] == repaired + 1
    assert sent["signature_user_id"] == alice.db.get_meta("user_id")
    assert _server_entry_dek(db, x2) == _key_of(t["laptop"], t["fin"])
    assert _server_object(db, s2)["parent_ref"] == t["fin"]
    assert alice.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (s2,))[0] == t["fin"]
    assert _reads(t["laptop"], url, x2) == "alice-desk"
    assert _reads(t["bob"], url, x2) not in {*ALICES, "admin-v2"}


@pytest.mark.parametrize("way", ["server", "resync"])
@pytest.mark.parametrize("only_s2", [True, False], ids=["only_s2", "x2_forged"])
def test_an_open_honest_conflict_then_the_forgery_drops_to_the_shadow(server, tmp_path, only_s2, way):  # noqa: F811
    """B2. Red without verified_copy in put_back_for_resync (resync): x2
    ended v1 'a1' while the server held the admin's v2, with no queue and
    no conflict."""
    url, db = server
    t = _team(url, tmp_path)
    s2, x2 = _alice_folder(t, url)
    laptop = t["laptop"]
    adm = _client(laptop, url)
    adm.pull()
    alice = t["alice"]
    desk = _client(alice, url)
    desk.pull()
    alice.update_entry(x2, fields=[{"key": "password", "value": "alice-1", "sensitive": True}])
    laptop.update_entry(x2, fields=[{"key": "password", "value": "admin-v2", "sensitive": True}])
    assert adm.push()["conflicts"] == []
    honest = _server_object(db, x2)["version"]
    assert honest == 2
    desk.pull()
    assert [c["id"] for c in desk.get_pull_conflicts()] == [x2]  # left open: the shadow is 'admin-v2'
    _forge_all(db, t, s2, x2, only_s2)
    desk.pull()
    # An edit with an open question does not go out (package 3.2); it is named.
    assert [(c["id"], c.get("error")) for c in desk.push()["conflicts"] if c.get("error") != "admin only"] == [
        (x2, "conflict")]
    desk.pull()
    if way == "server":  # nothing of hers was refused: the ordinary answer to the honest question, no file
        assert desk.resolve_conflict(x2, "server") is None
    else:
        _drop(desk, tmp_path, x2, way)
    _ends_on_the_honest_copy(desk, db, t, url, s2, x2, lambda t: t["ops"], () if only_s2 else ("admin-v2",))
    assert alice.db.fetchone("SELECT version FROM entries WHERE id = ?", (x2,))[0] == honest


@pytest.mark.parametrize("only_s2", [True, False], ids=["only_s2", "x2_forged"])
def test_an_older_sezams_queue_with_an_open_conflict_drops_to_the_shadow(server, tmp_path, only_s2):  # noqa: F811
    """Review 9 N2 (AM10, not equivalent): the full resync's put-back filter
    asks verified_copy, not copy_of. A change queued by an older Sezam has
    no copy held (copy_of None), but the pull's conflict shadow is a
    verified copy. Red with copy_of in the filter: the row is left to the
    resync as before, and x2 shows her unsent 'alice-1' with nothing queued
    while the server holds 'admin-v2'."""
    url, db = server
    t = _team(url, tmp_path)
    s2, x2 = _alice_folder(t, url)
    laptop = t["laptop"]
    adm = _client(laptop, url)
    adm.pull()
    alice = t["alice"]
    desk = _client(alice, url)
    desk.pull()
    alice.update_entry(x2, fields=[{"key": "password", "value": "alice-1", "sensitive": True}])
    alice.db.execute("DELETE FROM vault_meta WHERE key = ?", (queued_base.PREFIX + x2,))  # queued by an older Sezam
    laptop.update_entry(x2, fields=[{"key": "password", "value": "admin-v2", "sensitive": True}])
    assert adm.push()["conflicts"] == []
    honest = _server_object(db, x2)["version"]
    desk.pull()
    assert [c["id"] for c in desk.get_pull_conflicts()] == [x2]
    assert queued_base.copy_of(alice.db, x2) is None
    _forge_all(db, t, s2, x2, only_s2)
    desk.pull()
    # An edit with an open question does not go out (package 3.2); it is named.
    assert [(c["id"], c.get("error")) for c in desk.push()["conflicts"] if c.get("error") != "admin only"] == [
        (x2, "conflict")]
    desk.pull()
    _drop(desk, tmp_path, x2, "resync")
    _ends_on_the_honest_copy(desk, db, t, url, s2, x2, lambda t: t["ops"], () if only_s2 else ("admin-v2",))
    assert alice.db.fetchone("SELECT version FROM entries WHERE id = ?", (x2,))[0] == honest


@pytest.mark.parametrize("only_sub", [True, False], ids=["only_sub", "x_forged"])
def test_after_a_full_resync_below_a_forged_folder_the_saved_copy_brings_sub_and_x_back(
        server, tmp_path, only_sub):  # noqa: F811
    """Review 9 N1, the way back (D4 rule 3): the P7 team, the admin's Sub
    and x in Fin; Carol and the server forge Sub into Ops (and x under Ops's
    key). Alice runs a full resync. The server then stops lying, its
    forgeries stay stored. 'sezam restore' of the file the resync saved
    (as the CLI stages and installs it): Sub in Fin, x 'v1' read, nothing
    queued, no conflict, clean syncs; later pulls do not take the forged
    move, Bob reads nothing."""
    url, db = server
    t = _team(url, tmp_path)
    alice = t["alice"]
    desk = _client(alice, url)
    desk.pull()
    _forge_move(db, t, only_sub=only_sub)
    desk.pull()
    saved = Path(desk.full_resync(confirmed=True)["saved_to"])
    assert saved.is_file()
    for _ in range(2):
        desk.push()
        desk.pull()
    vault_dir = alice.db.path.parent
    alice.lock()
    staging = stage_file(vault_dir, saved, "the copy the full resync saved")
    try:
        install_staged(vault_dir, staging)
    finally:
        discard_staged(staging)
    alice = Vault(vault_dir)
    alice.unlock(PASSWORD)
    desk = _client(alice, url)
    for _ in range(4):
        refused = [c for c in desk.push()["conflicts"] if c.get("error") != "admin only"]
        assert refused == [], refused
        desk.pull()
        assert desk.get_pull_conflicts() == []
        assert not alice.db.fetchall("SELECT object_id FROM outbox WHERE kind = 'write'")
        assert alice.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (t["sub"],))[0] == t["fin"]
        assert [f["value"] for f in alice.read_entry(t["x"])["fields"]] == ["v1"]
    assert _server_object(db, t["sub"])["parent_ref"] == t["ops"]  # the forgery stays stored
    assert _server_object(db, t["sub"])["signature_user_id"] == t["carol_id"]
    assert _reads(t["bob"], url, t["x"]) != "v1"
