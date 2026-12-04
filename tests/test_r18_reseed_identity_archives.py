"""R18 #513 (capability finding 787): the rotation certificates a reseed sends back.

The emptied server takes an archived identity key only as it took the
rotation itself: the old key authorized the successor, the successor signed
the certificate, and the chain ends at the keys the reseed proved. A
certificate that does not verify refuses the reseed and creates nothing; the
reseeding device leaves out one it cannot verify itself.
"""

from __future__ import annotations

import pytest

from sezam.vault.reseed import _archives_to_send, reseed_message, reseed_server
from sezam.vault.sync_client import SyncClient
from sezam.vault.sync_common import OWN_IDENTITY_ARCHIVES_META, ServerError, own_identity_archives
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, server  # noqa: F401
from tests.test_key_bound_after_restore_sm18 import _rotate
from tests.test_rollback_commit_token_sm7 import _two_devices


def _bootstrap_with(laptop, url, archives):
    user_id = laptop.db.get_meta("user_id")
    username = laptop.db.get_meta("username")
    keypair = laptop.keypair
    client = SyncClient(laptop.db, url, keypair, user_id)
    challenge = client._request("POST", "/api/auth/challenge", {"username": username})["challenge"]
    message = reseed_message(bytes.fromhex(challenge), user_id, username,
                             keypair.signing_pk, keypair.encryption_pk,
                             int(laptop.db.get_meta("key_epoch") or 0))
    return client._request("POST", "/api/bootstrap", {
        "username": username, "user_id": user_id,
        "signing_pk": keypair.signing_pk.hex(), "encryption_pk": keypair.encryption_pk.hex(),
        "key_epoch": int(laptop.db.get_meta("key_epoch") or 0), "challenge": challenge,
        "signature": keypair.to_nacl_signing_key().sign(message).signature.hex(),
        "archived_keys": archives,
    })


def _forged(archive: dict, field: str) -> dict:
    value = archive[field]
    return {**archive, field: ("0" if value[0] != "0" else "1") + value[1:]}


@pytest.mark.parametrize("field", ["authorization_signature", "rotation_signature", "successor_signing_pk"])
def test_the_server_refuses_a_certificate_that_does_not_verify(server, tmp_path, field):  # noqa: F811
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    _rotate(laptop, url)
    [archive] = own_identity_archives(laptop.db)
    assert archive["successor_signing_pk"] == laptop.keypair.signing_pk.hex()

    _wipe(db)
    with pytest.raises(ServerError) as refused:
        _bootstrap_with(laptop, url, [_forged(archive, field)])
    assert refused.value.status == 400
    assert not db._storage["users"] and not db._storage["user_key_archives"]
    _bootstrap_with(laptop, url, [archive])
    [row] = db._storage["user_key_archives"]
    assert bytes(row["signing_pk"]).hex() == archive["signing_pk"]
    phone.lock()
    laptop.lock()


def test_the_reseed_leaves_out_a_certificate_it_cannot_verify(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    _rotate(laptop, url)
    [archive] = own_identity_archives(laptop.db)
    laptop.db.set_meta_json(OWN_IDENTITY_ARCHIVES_META, [_forged(archive, "rotation_signature")])
    user_id = laptop.db.get_meta("user_id")
    assert _archives_to_send(laptop.db, user_id, laptop.keypair) == []

    _wipe(db)
    assert not reseed_server(laptop, url, PASSWORD)["conflicts"]
    assert not db._storage["user_key_archives"]
    phone.lock()
    laptop.lock()
