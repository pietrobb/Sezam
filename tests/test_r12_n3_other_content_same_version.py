"""Review 12 of d70aba5, N3: lost_by_server compared versions only.

The laptop sent its edit of db01 (version 2). The server was restored from
an older backup, and the phone (same account) wrote its own version 2 of
db01 there. The laptop saw the rollback, took the server's state (full
resync) and restored its copy from before it: lost_by_server called the
same version "no loss", nothing went out again, and the next pull reported
a false EQUIVOCATION and kept the laptop's copy apart for good. The
laptop's edit reached no other device and no conflict ever named it.

Now other content at the version held (or above) is a conflict: the
laptop's copy is sent on no server copy, the server refuses it, and the
user chooses; the phone's copy on the server is not overwritten unasked.
"""

from __future__ import annotations

import copy

from sezam.vault.crud import Vault
from sezam.vault.snapshots import install_staged, stage_file
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    server,
)
from tests.test_rollback_commit_token_sm7 import _add, _folder, _restore, _two_devices


def _db01(vault) -> str:
    return next(e["id"] for e in vault.list_entries(_folder(vault)) if e["name"] == "db01")


def _password(vault) -> str:
    return vault.get_field_value(_db01(vault), "password")


def _edit(vault, value: str) -> None:
    vault.update_entry(_db01(vault), fields=[{"key": "password", "value": value, "sensitive": True}])


def test_a_restored_server_with_other_content_at_the_version_held_is_a_conflict(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    client, phone_client = _client(laptop, url), _client(phone, url)
    _add(laptop, "db01")
    client.push()
    phone_client.pull()
    backup = copy.deepcopy(db._storage)  # db01 at version 1

    _edit(laptop, "laptop")
    assert client.push()["accepted"]
    _restore(db, backup)
    _edit(phone, "phone")  # the phone's own version 2 of db01
    assert phone_client.push()["accepted"]
    assert client.pull().get("rollback_warning")
    export = tmp_path / "before-resync" / "sezam.db"
    export.parent.mkdir()
    client.full_resync(confirmed=True, dirty_export_path=export)
    vault_dir = laptop.db.path.parent
    laptop.lock()

    install_staged(vault_dir, stage_file(vault_dir, export, "copy"))
    restored = Vault(vault_dir)
    restored.unlock(PASSWORD)
    try:
        again = _client(restored, url)
        pulled = again.pull()
        assert not pulled.get("equivocations"), pulled
        again.push()
        again.pull()
        db01 = _db01(restored)
        conflict = restored.db.fetchone("SELECT server_version FROM sync_conflicts WHERE object_id = ?", (db01,))
        assert conflict is not None, "the laptop's edit is named by no conflict"
        assert _password(restored) == "laptop"  # kept here until the user chooses
        phone_client.pull()
        assert _password(phone) == "phone"  # not overwritten unasked
    finally:
        restored.lock()
