"""R18-M6 (review f474fc4): a pull during the web's re-key does not empty the archived key.

The web builds a member removal's re-key without the sync lock: a pull may
end between its awaits. A full pull opens every key into new buffers and
wipes the ones it let go of (R17-R9c) - also the old folder key the re-key
still held and wrapped into the archive afterwards. The archive then held
32 zero bytes, and whoever opens an item still under the old key through it
(another member, an item the re-key could not seal again) got nothing. The
re-key now works on its own copy of the old key.
"""

from __future__ import annotations

from sezam import cli
from sezam.crypto.aead import decrypt_dek_wrap
from sezam.models import ulid_to_bytes
from sezam.vault import revocation
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _member
from tests.web_tab import WebTab


def test_the_archive_of_a_web_rekey_holds_the_old_key_after_a_pull_during_it(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Team")
    laptop.create_entry(folder, "db01", [{"key": "password", "value": "pw"}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member, folder, "read", confirm_fingerprint=lambda _fp: True)
    old_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
    old_raw = bytes(desk._dek_mgr.unlock_dek(old_dek))

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        revoked = tab.do("revoke_with_full_pull_during_rekey", user_id=member)
        assert revoked["error"] is None, revoked
    finally:
        tab.kill()

    desk.pull()
    new_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]
    assert new_dek != old_dek
    archive = laptop.db.fetchone("SELECT id, encrypted_dek FROM dek_archive WHERE replaced_by = ?", (new_dek,))
    archived = decrypt_dek_wrap(
        bytes(archive["encrypted_dek"]), desk._dek_mgr.unlock_dek(new_dek), ulid_to_bytes(archive["id"])
    )
    assert bytes(archived) == old_raw
    assert any(old_raw)
    laptop.lock()
