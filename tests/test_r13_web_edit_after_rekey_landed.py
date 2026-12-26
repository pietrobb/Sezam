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

Since I12 the admin's page makes the re-key the log waits for itself, at every
sync. The page here is one whose own re-key did not get through (_waits_for):
it holds the log that waits, and the laptop's re-key is the one that lands.
"""

from __future__ import annotations

import pytest

from sezam import cli, teamlog
from sezam.vault import revocation
from tests.test_integration_client_server import PASSWORD, _client, _entry_value, _vault, server  # noqa: F401
from tests.test_r13_d15_sa_web_lost_rekey import _state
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
    nodes["member"] = member
    if change is not None:
        _wait_for_rekey(laptop, desk, member, folder, monkeypatch, change)
    return laptop, desk, folder, entry, old_dek, nodes


def _wait_for_rekey(laptop, desk, member, folder, monkeypatch, change):
    """The member lowered to read or removed: the log waits for the folder's re-key (not sent)."""
    if change == "lowered":
        # R16-N6: write -> read is logged; its re-key goes with the next push.
        revocation.grant_member(laptop, desk, member, folder, "read", confirm_fingerprint=lambda _fp: True)
        return
    def no_push(*_a, **_k):
        raise RuntimeError("Network error: the push did not get through")

    with monkeypatch.context() as m:
        m.setattr(desk, "push", no_push)
        with pytest.raises(revocation.RekeyPending):
            revocation.revoke_member(laptop, desk, member)


def _waits_for(tab, db, folder, action, **step):
    """``action`` in the page, which syncs; its own re-key does not arrive (I12)."""
    keys = [o["id"] for o in db._storage["vault_objects"] if o["object_type"] == "dek"]
    lost = {"method": "POST", "path": "/api/sync", "mode": "before"}
    result = tab.do(action, fail=lost, **step)
    assert result["error"] is None and result["failure"]["fired"], result
    assert [o["id"] for o in db._storage["vault_objects"] if o["object_type"] == "dek"] == keys
    assert not teamlog.may_seal(_state(db), folder)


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
        _waits_for(tab, db, folder, "login", username="admin", password=PASSWORD)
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
        _waits_for(tab, db, folder, "login", username="admin", password=PASSWORD)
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
        _waits_for(tab, db, folder, "login", username="admin", password=PASSWORD)
        before = _version(db, entry)
        edit = dict(mode="entry", id=entry, name="db01", parent=folder,
                    fields=[{"key": "password", "value": "from-the-web"}])
        saved = tab.do("save_object", **edit,
                       fail={"method": "POST", "path": "/api/sync", "mode": "before", "always": True})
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


def _as_the_phone_writes_it(laptop, desk, entry, dek_id, extra):
    """The entry as the phone writes it (vault_service): meta {name, tags},
    no created_at/modified_at; fields {key, value, sensitive}, no
    sort_order. Sealed here with the folder's key and sent from the desktop."""
    import json

    from sezam.crypto.aead import BlobKind, encrypt
    from sezam.models import ulid_to_bytes

    desk.pull()
    laptop.update_entry(entry, fields=[{"key": "password", "value": "phone-1", "sensitive": True}])
    version = laptop.db.fetchone("SELECT version FROM entries WHERE id = ?", (entry,))[0]
    dek = laptop.dek_mgr.unlock_dek(dek_id)
    fields = [{"key": "password", "value": "phone-1", "sensitive": True}, *extra]
    for column, kind, plain in (("encrypted_meta", BlobKind.ENTRY_META, {"name": "db01", "tags": []}),
                                ("encrypted_data", BlobKind.ENTRY_DATA, {"fields": fields})):
        sealed = encrypt(plaintext=json.dumps(plain).encode(), dek=dek, dek_id=ulid_to_bytes(dek_id),
                         object_id=ulid_to_bytes(entry), version=version, blob_kind=kind)
        laptop.db.execute(f"UPDATE entries SET {column} = ? WHERE id = ?", (sealed, entry))
    assert desk.push()["conflicts"] == []


@pytest.mark.parametrize("change", ["lowered", "removed"])
@pytest.mark.parametrize("extra", [0, 2], ids=["one_field", "three_fields"])
@pytest.mark.parametrize("writer", ["web", "phone"])
def test_the_pages_own_landed_edit_sealed_again_by_the_rekey_is_no_change(
    server, tmp_path, monkeypatch, change, extra, writer  # noqa: F811
):
    """Review 2 B1: the page wrote the entry last (its fields carry no
    sort_order), or the phone did (no sort_order, and its meta carries no
    created_at/modified_at). The desktop re-seals it through its model
    (EntryMeta, EntryField from_dict/to_dict), which writes sort_order 0 into
    every field and the time of the re-seal into a missing created_at and
    modified_at: the same entry for every client. The page's next edit (its
    log stale, the re-key landed) must go out under the new key; before, that
    copy counted as another device's change: a false 'Sync conflict' whose
    only way out (Use server) dropped the edit."""
    url, db = server
    laptop, desk, folder, entry, old_dek, nodes = _team_with_entry(url, tmp_path, monkeypatch, None)
    more = [{"key": f"k{i}", "value": f"v{i}", "sensitive": i == 1} for i in range(1, extra + 1)]

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        if writer == "web":
            first = tab.do("save_object", mode="entry", id=entry, name="db01", parent=folder,
                           fields=[{"key": "password", "value": "web-1"}, *more])
            assert first["error"] is None and not first["view"]["dirty"], first
            desk.pull()
        else:
            _as_the_phone_writes_it(laptop, desk, entry, old_dek, more)
        _wait_for_rekey(laptop, desk, nodes["member"], folder, monkeypatch, change)
        _waits_for(tab, db, folder, "refresh")  # the page holds the log that waits
        revocation.push_with_queued_revocations(laptop, desk)  # the re-key lands
        new_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
        assert new_dek != old_dek and _entry_dek(db, entry) == new_dek
        before = _version(db, entry)

        saved = tab.do("save_object", mode="entry", id=entry, name="db01", parent=folder,
                       fields=[{"key": "password", "value": "web-2"}, *more])
        assert saved["error"] is None, saved
        assert not saved["view"]["dirty"] and not saved["view"]["conflicts"], saved
        assert _version(db, entry) == before + 1
        assert _entry_dek(db, entry) == new_dek
    finally:
        tab.kill()

    desk.pull()
    assert _entry_value(laptop, "Team", "db01", "password") == "web-2"
    for field in more:
        assert _entry_value(laptop, "Team", "db01", field["key"]) == field["value"]
    laptop.lock()


def _as_an_older_desktop_reseals(monkeypatch):
    """The re-key of a desktop from before N4 review 2 B1 (crud.py
    _rekey_rows): it sealed an entry's meta and data again out of its model
    (EntryMeta, EntryData), which adds sort_order 0 to every field and the
    time of the re-seal to a missing created_at and modified_at. The current
    desktop seals the bytes it opened, so only such a re-key still reaches
    the page's normalisation (int8-fix: DW7-DW9 survived every other test
    of the integration)."""
    from sezam.crypto.aead import BlobKind
    from sezam.models import EntryData, EntryMeta
    from sezam.vault import crud

    model = {BlobKind.ENTRY_META: EntryMeta, BlobKind.ENTRY_DATA: EntryData}
    sealed = crud.encrypt

    def through_the_model(*, plaintext, blob_kind, **kw):
        if blob_kind in model:
            plaintext = model[blob_kind].from_json(plaintext).to_json()
        return sealed(plaintext=plaintext, blob_kind=blob_kind, **kw)

    monkeypatch.setattr(crud, "encrypt", through_the_model)


@pytest.mark.parametrize("extra", [0, 2], ids=["one_field", "three_fields"])
@pytest.mark.parametrize("writer", ["web", "phone"])
def test_an_older_desktops_rekey_through_its_model_is_no_change(
    server, tmp_path, monkeypatch, extra, writer  # noqa: F811
):
    """d15-tl review 2 B1 on the integration: the web or the phone wrote the
    entry last, and the re-key that lands is an older desktop's, which wrote
    the entry out of its model (sort_order 0 in every field, the re-seal's
    times in a meta that had none). The page's next edit goes out under the
    new key, no conflict; the laptop reads the web's values."""
    url, db = server
    laptop, desk, folder, entry, old_dek, nodes = _team_with_entry(url, tmp_path, monkeypatch, None)
    more = [{"key": f"k{i}", "value": f"v{i}", "sensitive": i == 1} for i in range(1, extra + 1)]

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        if writer == "web":
            first = tab.do("save_object", mode="entry", id=entry, name="db01", parent=folder,
                           fields=[{"key": "password", "value": "web-1"}, *more])
            assert first["error"] is None and not first["view"]["dirty"], first
            desk.pull()
        else:
            _as_the_phone_writes_it(laptop, desk, entry, old_dek, more)
        _wait_for_rekey(laptop, desk, nodes["member"], folder, monkeypatch, "lowered")
        _waits_for(tab, db, folder, "refresh")  # the page holds the log that waits
        with monkeypatch.context() as m:
            _as_an_older_desktop_reseals(m)
            revocation.push_with_queued_revocations(laptop, desk)  # the re-key lands
        new_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
        assert new_dek != old_dek and _entry_dek(db, entry) == new_dek
        before = _version(db, entry)

        saved = tab.do("save_object", mode="entry", id=entry, name="db01", parent=folder,
                       fields=[{"key": "password", "value": "web-2"}, *more])
        assert saved["error"] is None, saved
        assert not saved["view"]["dirty"] and not saved["view"]["conflicts"], saved
        assert _version(db, entry) == before + 1
        assert _entry_dek(db, entry) == new_dek
    finally:
        tab.kill()

    desk.pull()
    assert _entry_value(laptop, "Team", "db01", "password") == "web-2"
    for field in more:
        assert _entry_value(laptop, "Team", "db01", field["key"]) == field["value"]
    laptop.lock()


def test_a_laptop_edit_of_the_phones_entry_meanwhile_still_queues_the_conflict(
    server, tmp_path, monkeypatch  # noqa: F811
):
    """Attack on the rule above: the phone wrote the entry last (no times in
    its meta), the re-key landed and the laptop also edited a value. The
    times the laptop's edit writes are left out of the comparison (the copy
    the user opened has none), so only the fields tell the change: the page
    must still not overwrite it unseen. The edit is queued as the conflict,
    the server keeps the laptop's value, and Use server ends synced with it."""
    url, db = server
    laptop, desk, folder, entry, _old, nodes = _team_with_entry(url, tmp_path, monkeypatch, None)
    _as_the_phone_writes_it(laptop, desk, entry, _old, [])
    _wait_for_rekey(laptop, desk, nodes["member"], folder, monkeypatch, "lowered")
    tab = WebTab(url, tmp_path / "tab.log")
    try:
        _waits_for(tab, db, folder, "login", username="admin", password=PASSWORD)
        revocation.push_with_queued_revocations(laptop, desk)
        laptop.update_entry(entry, fields=[{"key": "password", "value": "laptop-edit", "sensitive": True}])
        desk.push()
        on_server = _version(db, entry)

        saved = tab.do("save_object", mode="entry", id=entry, name="db01", parent=folder,
                       fields=[{"key": "password", "value": "from-the-web"}])
        assert "Sync conflict" in (saved["error"] or ""), saved
        assert saved["view"]["dirty"] == [entry] and saved["view"]["conflicts"] == [entry], saved
        assert _version(db, entry) == on_server

        way_out = tab.do("use_server")
        assert way_out["error"] is None, way_out
        assert not way_out["view"]["dirty"] and not way_out["view"]["conflicts"], way_out
    finally:
        tab.kill()
    desk.pull()
    assert _entry_value(laptop, "Team", "db01", "password") == "laptop-edit"
    laptop.lock()
