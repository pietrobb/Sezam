"""Stateful test finding SM65: a reset with shares on a restored server.

The server was restored from a backup that predates the laptop's last push,
and the phone then added a folder (a folder key the laptop never saw). The
laptop's password was reset with the shares; that change misses the folder
key, and the pull meant to bring it saw the restore and applied nothing. The
way out once named needed the password the user forgot. The reset now asks
for the full resync, makes it when the user agrees, and then goes out.
"""

from __future__ import annotations

import copy

import pytest

from sezam.vault import org_recovery_server
from sezam.vault.key_change import ServerWentBack
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_rollback_commit_token_sm7 import _add, _restore, _two_devices

RECOVERED = "laptop-rec-sm65!"


def test_org_recovery_on_a_restored_server_asks_for_the_full_resync(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client, phone_client = _client(laptop, url), _client(phone, url)
    shares = org_recovery_server.setup_and_register(laptop, PASSWORD, 2, 3).shares
    laptop_client.push()
    phone_client.pull()
    backup = copy.deepcopy(db._storage)
    _add(laptop, "lost")
    laptop_client.push()

    _restore(db, backup)
    phone.create_node("G")
    assert phone_client.push()["accepted"]

    laptop.lock()
    with pytest.raises(ServerWentBack, match="--full-resync"):
        laptop.org_recovery(shares[:2], RECOVERED)
    org_recovery_server.reset_with_shares(laptop, shares[:2], RECOVERED, take_server_state=True)
    phone_client.adopt_rotated_key_material(phone, RECOVERED)
    phone_client.pull()
    # RC1 #528 rule (b): what the restored server lost is not sent again.
    assert "lost" not in {e["name"] for n in phone.list_nodes() for e in phone.list_entries(n["id"])}
    assert "G" in {n["name"] for n in laptop.list_nodes()}
    laptop.lock()
    phone.lock()
