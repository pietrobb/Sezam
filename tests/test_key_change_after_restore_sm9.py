"""Stateful test finding SM9: a password change the restored server can never take.

The laptop changed the password and the server took it; then the server was
restored from a backup made before. The laptop's next change proved the
password it last sent, which the server no longer had, and was refused with
403 on every sync. The change now learns first what the server has, says so
and changes nothing; the device takes over the password the server has.
"""

from __future__ import annotations

import copy

import pytest

from sezam import cli
from sezam.vault.key_change import ServerWentBack
from sezam.vault.sync_client import KeyEpochStale
from tests.key_changes import change_keys
from tests.test_integration_client_server import (
    PASSWORD,
    _client,
    _vault,
    server,  # noqa: F401  (fixture)
)

FIRST = "first-new-pw!"
SECOND = "second-new-pw!"


def _change(vault, url, old: str, new: str) -> dict:
    change_keys(vault, old, new)
    return _client(vault, url).push()


def test_change_refused_by_restored_server_names_the_way_out(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    laptop.create_node("F")
    cli._server_connect_flow(url, laptop, PASSWORD)
    backup = copy.deepcopy(db._storage)
    _change(laptop, url, PASSWORD, FIRST)
    db._storage.clear()
    db._storage.update(copy.deepcopy(backup))

    with pytest.raises(ServerWentBack, match="Nothing was changed"):
        change_keys(laptop, FIRST, SECOND)
    laptop.lock()
    laptop.unlock(FIRST)

    # The way out: the full resync asks for the password the server has now.
    client = _client(laptop, url)
    with pytest.raises(KeyEpochStale):
        client.full_resync(confirmed=True)
    client.adopt_rotated_key_material(laptop, PASSWORD)
    client.full_resync(confirmed=True)
    laptop.lock()
    laptop.unlock(PASSWORD)
    # And a new change goes out normally.
    assert not _change(laptop, url, PASSWORD, SECOND)["conflicts"]
    laptop.lock()
    laptop.unlock(SECOND)
    laptop.lock()
