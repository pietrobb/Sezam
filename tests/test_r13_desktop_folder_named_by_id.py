"""R13 small-ends 3 (rekey-net review 2, N1): a folder whose title does not open
is not left on the old key by the desktop's removal.

Left there, every device that did not hold the folder yet refused it with all
that is in it, until that one desktop renamed it; with the desktop lost first,
nobody could. The page seals such a folder with its id for a name; so does the
desktop now, and it stays named until somebody renames it.
"""

from __future__ import annotations

import pytest

from sezam.vault.rekey_net import stay_lines
from tests.test_integration_client_server import _client, server  # noqa: F401
from tests.test_r13_rekey_net import _bad_item, _key_of, _password, _pw, _remove, _server_object, _team
from tests.test_r13_rekey_net_page import _new_desktop, _sign_in
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)
from tests.web_tab import WebTab


@pytest.mark.parametrize("what", ["the shared folder's title does not open", "title does not open"])
def test_new_devices_have_a_folder_whose_title_does_not_open(server, tmp_path, what):  # noqa: F811
    url, db = server
    t = _team(url, tmp_path)
    folder, laptop, client = _bad_item(db, url, t, what), t["laptop"], _client(t["laptop"], url)
    client.pull()
    z = laptop.create_entry(folder, "z", _pw("below"))
    assert client.push()["conflicts"] == []
    new = _remove(t, url, "carol", _key_of(laptop, t["fin"]))
    assert client.push()["conflicts"] == []
    assert bytes(_server_object(db, folder)["payload"])[3:29].decode() == new

    tab = WebTab(url, tmp_path / "tab.log")
    try:
        seen = _sign_in(tab)
        assert (seen.get("x"), seen.get("z")) == ("v1", "below"), seen
    finally:
        tab.kill()
    desktop = _new_desktop(url, tmp_path)
    assert _password(desktop, z) == "below" and _password(desktop, t["x"]) == "v1"
    parent = None if folder == t["fin"] else t["fin"]
    assert f"({folder})" in [node["name"] for node in desktop.list_nodes(parent)]

    # Named by every push until somebody renames it, and sealed once only.
    sealed_at = _server_object(db, folder)["version"]
    for _ in range(2):
        assert client.push()["conflicts"] == []
        lines = [line for line in stay_lines(laptop.db) if folder in line]
        assert len(lines) == 1 and "rename the folder" in lines[0] and "old key" not in lines[0]
    assert _server_object(db, folder)["version"] == sealed_at
    desktop.rename_node(folder, "Named again")
    assert _client(desktop, url).push()["conflicts"] == []
    client.pull()
    client.push()
    assert stay_lines(laptop.db) == []
    assert "Named again" in [node["name"] for node in laptop.list_nodes(parent)]
