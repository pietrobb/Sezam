"""Review 12 of d70aba5 (low): own folders deeper than 64 the other devices refuse.

R11-P1-1 made every client refuse a folder or item with 64 folders or more
above it (the walks up stop there). The desktop still created such a folder
(or an item in it, or moved a subtree down there): it kept it, the server
took it, and every other device refused it for good, the user's own one
included. The two devices of one account disagreed on the tree.

Now the desktop refuses what the others would refuse: what it holds, the
others hold too.
"""

from __future__ import annotations

import pytest

from sezam import cli
from sezam.vault.sync_writers import IGNORED_WRITES_META
from tests.test_cross_client_password_change import _phone
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices

LEVELS = 70  # past the limit of 64
PHONE_TEST = "test/phone_depth_limit_test.dart"


def _live(vault) -> tuple[set[str], set[str]]:
    nodes = {r["id"] for r in vault.db.fetchall("SELECT id FROM nodes WHERE is_deleted = 0")}
    entries = {r["id"] for r in vault.db.fetchall("SELECT id FROM entries WHERE is_deleted = 0")}
    return nodes, entries


def _chain(vault, top: str, levels: int) -> list[str]:
    """Folders nested below `top`, as many as the vault creates (up to `levels`)."""
    chain = [top]
    for level in range(levels):
        try:
            chain.append(vault.create_node(f"L{level}", parent_id=chain[-1]))
        except ValueError:
            break
    return chain


def _same_tree(laptop, phone, url) -> None:
    _client(laptop, url).push()
    _client(phone, url).pull()
    assert _live(phone) == _live(laptop), "a folder or item the laptop holds the phone refused"


def _entry(vault, folder: str, name: str) -> str:
    return vault.create_entry(folder, name, [{"key": "password", "value": name, "sensitive": True}])


def test_a_folder_past_the_limit_is_not_created(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop, phone = _two_devices(url, tmp_path)
    chain = _chain(laptop, _folder(laptop), LEVELS)
    assert len(chain) < LEVELS, "the laptop created every level"
    _same_tree(laptop, phone, url)


def test_an_item_past_the_limit_is_not_created(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop, phone = _two_devices(url, tmp_path)
    deepest = _chain(laptop, _folder(laptop), LEVELS)[-1]
    with pytest.raises(ValueError):
        _entry(laptop, deepest, "too deep")
    _same_tree(laptop, phone, url)


def test_a_subtree_is_not_moved_past_the_limit(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop, phone = _two_devices(url, tmp_path)
    low = _chain(laptop, _folder(laptop), 40)
    branch = _chain(laptop, laptop.create_node("B"), 30)
    _entry(laptop, branch[-1], "at the bottom")
    with pytest.raises(ValueError):
        laptop.move_node(branch[0], low[-1])
    _same_tree(laptop, phone, url)


def test_an_item_is_not_moved_past_the_limit(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop, phone = _two_devices(url, tmp_path)
    deepest = _chain(laptop, _folder(laptop), LEVELS)[-1]
    item = _entry(laptop, _folder(laptop), "item")
    with pytest.raises(ValueError):
        laptop.move_entry(item, deepest)
    _same_tree(laptop, phone, url)


def test_the_phone_creates_nothing_the_laptop_refuses_as_too_deep(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    laptop.create_node("Servers")
    cli._server_connect_flow(url, laptop, PASSWORD)
    before = _live(laptop)[0]
    seen: dict = {}

    def pushed():
        _client(laptop, url).pull()
        seen["ignored"] = laptop.db.get_meta_json(IGNORED_WRITES_META) or {}
        seen["new"] = _live(laptop)[0] - before

    _phone(url, tmp_path, {"username": "admin", "password": PASSWORD}, {"pushed": pushed}, PHONE_TEST)
    assert seen["ignored"] == {}, "the laptop refused what the phone created"
    # Servers has one folder above it: L61 has 63, the most any client takes.
    assert len(seen["new"]) == 62
    laptop.lock()


def test_the_deepest_allowed_folder_reaches_the_other_device(server, tmp_path):  # noqa: F811
    url, _db = server
    laptop, phone = _two_devices(url, tmp_path)
    chain = _chain(laptop, _folder(laptop), LEVELS)
    _entry(laptop, chain[-2], "one above the deepest")
    _same_tree(laptop, phone, url)
    assert chain[-1] in _live(phone)[0]
