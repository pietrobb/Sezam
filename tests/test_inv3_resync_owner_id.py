"""INV-3 (docs/ROOT_CAUSE_PLAN.md S4): a DEK's owner_id is not signed.

A server that answers a full resync with DEK wraps from before a password
change (a lie, or a restore that kept the account) serves wraps no key of this
account opens now; taken over, every entry would be unreadable. A wrap this
device opens is not swapped for one it does not (review 7c10379 H1), whatever
owner_id the server names: whose DEK it is comes from its verified signature.
"""

from __future__ import annotations

import copy

import pytest

from sezam import cli
from tests.key_changes import change_keys
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _entry_value,
    _vault,
    server,
)

FIRST = "first-new-pw!"


@pytest.mark.parametrize("relabel", [False, True], ids=["honest", "owner_id lie"])
def test_full_resync_takes_no_dek_under_an_older_kek_whatever_its_owner_id(server, tmp_path, relabel):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    folder = laptop.create_node("Servers")
    laptop.create_entry(folder, "db01", [{"key": "password", "value": "s3cret", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    me = laptop.db.get_meta("user_id")
    kept = {o["id"]: copy.deepcopy(o) for o in db._storage["vault_objects"] if o["object_type"] == "dek"}
    change_keys(laptop, PASSWORD, FIRST)
    assert not _client(laptop, url).push()["conflicts"]
    # The server answers with the wraps it kept from before that change:
    # under the first KEK, validly signed when they were current.
    objects = db._storage["vault_objects"]
    objects[:] = [copy.deepcopy(kept[o["id"]]) if o["id"] in kept else o for o in objects]

    client = _client(laptop, url)
    deks = [o for o in db._storage["vault_objects"] if o["object_type"] == "dek" and not o["is_deleted"]]
    assert deks and all(o.get("signature_user_id") in (None, me) for o in deks)
    if relabel:
        for obj in deks:
            obj["owner_id"] = "someone-else"  # the lie; the signature still names this account

    client.full_resync(confirmed=True)
    assert _entry_value(laptop, "Servers", "db01", "password") == "s3cret"
    laptop.lock()
    laptop.unlock(FIRST)
    assert _entry_value(laptop, "Servers", "db01", "password") == "s3cret"
    laptop.lock()
