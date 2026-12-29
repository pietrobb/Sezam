"""Open, not repaired: one answer of the server without any items, and the
page makes a new top folder "Vault", signs it and sends it.

A page that sees no folder takes the account for a new one
(``pullAndBuildTreeLocked`` in web/static/js/app.js, "Auto-create root
folder"). It does not ask whether the server has said before, or says in the
same answer, that there is something. Then it pulls again. A server that keeps
answering "nothing" gets one more folder each time, and the sign-in does not
end. Nothing is lost and nobody reads anything; the account has an empty
second "Vault" on every device.

Only a server that lies does this. The random test lies so too
(``server_lies_to_the_web_in_a_field``, PullResponse.objects, way 0).

"xfail, strict": the test turns red when the page is repaired. Then the mark
goes, and with it the turn in
``test_sync_state_machine_server_lies_to_the_web_in_a_field``.
"""

from __future__ import annotations

import pytest

from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_r11_web_rollback_one_reply import _lie, _names, _setup
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab


def _top_folders(db) -> list[str]:
    return sorted(o["id"] for o in db._storage["vault_objects"]
                  if o["object_type"] == "node" and o["parent_ref"] is None and not o["is_deleted"])


@pytest.mark.xfail(strict=True, raises=AssertionError, reason="open: the page makes a second top folder")
def test_one_answer_without_items_makes_no_second_top_folder(server, tmp_path):  # noqa: F811
    url, db = server
    _laptop, _folder, tab = _setup(url, tmp_path)
    tab.kill()
    before = _top_folders(db)
    if len(before) != 1:
        pytest.fail(f"the set-up is wrong, not the page: {before}")
    tab = WebTab(url, tmp_path / "again.log")
    try:
        login = tab.do("login", username="admin", password=PASSWORD, fail=_lie(objects=[]))
        if not login["failure"]["fired"]:
            pytest.fail(f"the made-up answer was not sent: {login}")
        assert _top_folders(db) == before
        assert "db01" in _names(login["view"])
    finally:
        tab.kill()
