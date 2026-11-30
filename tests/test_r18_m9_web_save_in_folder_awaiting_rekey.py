"""R18-M9 (review f474fc4, deep cases 1 and 4): the web saves in a folder whose re-key it has not pulled.

The laptop removed a member; the removal reached the team log, its re-key of
the shared folder went with a later push. The page had pulled in between:
by its log the folder waits for a re-key. Creating a subfolder or renaming
the folder was refused ('folder waits for a re-key') with nothing queued,
although the server already held the re-key - the page only had to pull.
(Renaming the folder itself was not refused here; it stays as a check.)
As its Retry does (R16-Z SM17), the save now pulls once and seals the change
under the folder's current key.
"""

from __future__ import annotations

import pytest

from sezam import cli
from sezam.vault import revocation
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_queued_change_after_rekey_sm70 import _member
from tests.web_tab import WebTab


@pytest.mark.parametrize("change", ["create_subfolder", "rename_folder"])
def test_a_web_save_in_a_folder_whose_rekey_landed_since_its_pull_goes_out(
    server, tmp_path, monkeypatch, change  # noqa: F811
):
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Team")
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    member = _member(url, tmp_path, laptop, desk)
    revocation.grant_member(laptop, desk, member, folder, "read", confirm_fingerprint=lambda _fp: True)

    def no_push(*_a, **_k):
        raise RuntimeError("Network error: the push did not get through")

    with monkeypatch.context() as m:
        m.setattr(desk, "push", no_push)
        with pytest.raises(revocation.RekeyPending):
            revocation.revoke_member(laptop, desk, member)  # the removal is logged, its re-key is not sent

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        assert tab.do("login", username="admin", password=PASSWORD)["error"] is None
        revocation.push_with_queued_revocations(laptop, desk)  # the re-key lands; the page has not pulled it
        new_dek = laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0]

        if change == "create_subfolder":
            saved = tab.do("save_object", mode="folder", name="Sub", parent=folder)
        else:
            saved = tab.do("save_object", mode="folder", id=folder, name="Team2", parent="ROOT")
        assert saved["error"] is None, saved
        assert not saved["view"]["dirty"], saved
    finally:
        tab.kill()

    desk.pull()
    if change == "create_subfolder":
        assert laptop.db.fetchone("SELECT 1 FROM nodes WHERE parent_id = ?", (folder,))
    else:
        assert laptop.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))[0] == new_dek
    laptop.lock()
