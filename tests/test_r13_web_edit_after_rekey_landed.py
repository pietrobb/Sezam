"""R13 deep d15-tl: the web edits an entry of a folder whose re-key landed since its pull.

The admin lowered a member from write to read (or removed them): by the log
the folder waits for a re-key, and the page pulled that log. The laptop's
next push sent the re-key, which seals every item of the folder again, one
version up, with the same content under the new key. The page then saved an
edit of one of those items. Its rule refused the write by the log of its last
pull ('folder waits for a re-key'); as R18-M9 has it, the save pulled once to
seal under the folder's current key - but the pull showed the entry one
version up (the re-key's copy), which counted as "the object changed
meanwhile", so the page threw the stale refusal and saved nothing: the user
read that the folder still waits for a re-key that was already out.

A copy that differs from the one the user opened only by its version (same
parent, same content) is no change the user has to see first: the save goes
out on it, under the folder's new key. A real change of the entry meanwhile
still stops the save (second test).
"""

from __future__ import annotations

import pytest

from sezam import cli
from sezam.vault import revocation
from tests.test_integration_client_server import PASSWORD, _client, _entry_value, _vault, server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _entry_dek, _member
from tests.web_tab import WebTab


def _team_with_entry(url, tmp_path, monkeypatch, change):
    """A team folder with one entry, whose re-key the log waits for (not sent yet)."""
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Team")
    nodes = {"Other": laptop.create_node("Other")}
    entry = laptop.create_entry(folder, "db01", [{"key": "password", "value": "first", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member, folder, "write", confirm_fingerprint=lambda _fp: True)
    # Made in the team folder: under its key (no key of their own).
    nodes.update({name: laptop.create_node(name, parent_id=folder) for name in ("Sub", "Sub2")})
    desk.push()
    old_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
    if change == "lowered":
        # R16-N6: write -> read is logged; its re-key goes with the next push.
        revocation.grant_member(laptop, desk, member, folder, "read", confirm_fingerprint=lambda _fp: True)
    else:
        def no_push(*_a, **_k):
            raise RuntimeError("Network error: the push did not get through")

        with monkeypatch.context() as m:
            m.setattr(desk, "push", no_push)
            with pytest.raises(revocation.RekeyPending):
                revocation.revoke_member(laptop, desk, member)
    return laptop, desk, folder, entry, old_dek, nodes


def _version(db, obj_id):
    return next(o for o in db._storage["vault_objects"] if o["id"] == obj_id)["version"]


@pytest.mark.parametrize("change", ["lowered", "removed"])
def test_a_web_edit_of_an_item_the_landed_rekey_sealed_again_goes_out(
    server, tmp_path, monkeypatch, change  # noqa: F811
):
    url, db = server
    laptop, desk, folder, entry, old_dek, _nodes = _team_with_entry(url, tmp_path, monkeypatch, change)

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        before = _version(db, entry)
        revocation.push_with_queued_revocations(laptop, desk)  # the re-key lands; the page has not pulled it
        new_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
        assert new_dek != old_dek
        assert _version(db, entry) > before  # the re-key sealed the entry again
        assert _entry_dek(db, entry) == new_dek

        saved = tab.do("save_object", mode="entry", id=entry, name="db01", parent=folder,
                       fields=[{"key": "password", "value": "from-the-web"}])
        assert saved["error"] is None, saved
        assert not saved["view"]["dirty"], saved
        assert _entry_dek(db, entry) == new_dek  # not the key the member held
    finally:
        tab.kill()

    desk.pull()
    assert _entry_value(laptop, "Team", "db01", "password") == "from-the-web"
    laptop.lock()


@pytest.mark.parametrize("meanwhile", ["edited", "moved", "moved_folder", "deleted", "deleted_folder"])
def test_a_real_change_of_the_item_meanwhile_queues_the_edit_as_a_conflict(
    server, tmp_path, monkeypatch, meanwhile  # noqa: F811
):
    """Attack on the rule above (and review 1 B1, B2): the re-key landed and
    the laptop also changed the item (its content, its folder, the parent of
    the subfolder the page renames - the same name: only its parent differs)
    or deleted it (the entry, or the subfolder the page renames). The page must not
    undo that change unseen (R18-M9), nor tell the user to wait for a re-key
    that is out: the edit goes out on the copy the user opened, the server
    answers with the conflict, the edit is queued and the banner offers its
    way out (Use server). Nothing on the server changes; taken, the way out
    ends synced with the laptop's change."""
    url, db = server
    laptop, desk, folder, entry, _old, nodes = _team_with_entry(url, tmp_path, monkeypatch, "lowered")
    changed = nodes["Sub"] if meanwhile in ("moved_folder", "deleted_folder") else entry

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        revocation.push_with_queued_revocations(laptop, desk)
        if meanwhile == "edited":
            laptop.update_entry(entry, fields=[{"key": "password", "value": "laptop-edit", "sensitive": True}])
        elif meanwhile == "moved":
            laptop.move_entry(entry, nodes["Other"])
        elif meanwhile == "moved_folder":
            laptop.move_node(nodes["Sub"], nodes["Sub2"])
        elif meanwhile == "deleted":
            laptop.delete_entry(entry)
        else:
            laptop.delete_node(nodes["Sub"])
        desk.push()
        on_server = {o["id"]: (o["version"], bool(o.get("is_deleted"))) for o in db._storage["vault_objects"]}

        if meanwhile == "moved_folder":
            saved = tab.do("save_object", mode="folder", id=changed, name="Sub", parent=folder)
        elif meanwhile == "deleted_folder":
            saved = tab.do("save_object", mode="folder", id=changed, name="Sub renamed", parent=folder)
        else:
            saved = tab.do("save_object", mode="entry", id=entry, name="db01", parent=folder,
                           fields=[{"key": "password", "value": "from-the-web"}])
        assert "Sync conflict" in (saved["error"] or ""), saved
        assert "waits for a re-key" not in saved["error"], saved
        # Only the edit is queued (a folder gone meanwhile gets no new key).
        assert saved["view"]["dirty"] == [changed], saved
        assert saved["view"]["conflicts"] == [changed], saved
        assert {o["id"]: (o["version"], bool(o.get("is_deleted")))
                for o in db._storage["vault_objects"]} == on_server

        way_out = tab.do("use_server")
        assert way_out["error"] is None, way_out
        assert not way_out["view"]["dirty"] and not way_out["view"]["conflicts"], way_out
        assert {o["id"]: (o["version"], bool(o.get("is_deleted")))
                for o in db._storage["vault_objects"]} == on_server
    finally:
        tab.kill()

    desk.pull()
    if meanwhile == "edited":
        assert _entry_value(laptop, "Team", "db01", "password") == "laptop-edit"
    elif meanwhile == "moved":
        assert _entry_value(laptop, "Other", "db01", "password") == "first"
    elif meanwhile == "moved_folder":
        assert laptop.db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (nodes["Sub"],))[0] == nodes["Sub2"]
    else:
        table, obj = ("entries", entry) if meanwhile == "deleted" else ("nodes", nodes["Sub"])
        assert laptop.db.fetchone(f"SELECT is_deleted FROM {table} WHERE id = ?", (obj,))[0] == 1
    laptop.lock()


def test_while_the_log_still_waits_the_page_names_the_wait(server, tmp_path, monkeypatch):  # noqa: F811
    """Review 1 N3: the text 'folder waits for a re-key' reaches the user only
    while the pulled log still waits (the re-key not sent): nothing goes out,
    nothing is queued; the laptop's next push sends the re-key, and the same
    edit then goes out under the new key."""
    url, db = server
    laptop, desk, folder, entry, old_dek, _nodes = _team_with_entry(url, tmp_path, monkeypatch, "lowered")
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        before = _version(db, entry)
        edit = dict(mode="entry", id=entry, name="db01", parent=folder,
                    fields=[{"key": "password", "value": "from-the-web"}])
        saved = tab.do("save_object", **edit)
        assert "folder waits for a re-key" in (saved["error"] or ""), saved
        assert not saved["view"]["dirty"] and _version(db, entry) == before, saved

        revocation.push_with_queued_revocations(laptop, desk)
        new_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
        assert new_dek != old_dek
        saved = tab.do("save_object", **edit)
        assert saved["error"] is None and not saved["view"]["dirty"], saved
        assert _entry_dek(db, entry) == new_dek
    finally:
        tab.kill()
    desk.pull()
    assert _entry_value(laptop, "Team", "db01", "password") == "from-the-web"
    laptop.lock()
