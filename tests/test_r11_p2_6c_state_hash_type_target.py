"""Review 11 part 5.6 (R11-P2-6c): the state hash covers an object's type and
its target user, the signed fields R17-N1 left out.

A server that served an access envelope again at the same commit_seq naming
another user, or an object under another type, gave a state the checkpoint
took as unchanged. The formula changes, so a checkpoint names state_v 3 and
one with state_v 2 is refused (R11 part 3: no backward compatibility).
"""

from __future__ import annotations

import pytest

from sezam.crypto.keys import generate_keypair
from sezam.models import new_ulid
from sezam.vault import sync_core
from sezam.vault.db import VaultDB
from sezam.vault.sync_client import SyncClient
from tests.test_review_web import APP, _run, pytestmark  # noqa: F401


@pytest.fixture
def vault(tmp_path):
    db = VaultDB(tmp_path / "state_hash.db")
    db.open()
    db.create_schema()
    ids = {name: new_ulid() for name in ("dek", "envelope", "user", "other")}
    db.execute(
        "INSERT INTO deks (id, node_id, scope, encrypted_dek, version) VALUES (?, NULL, 'root', ?, 1)",
        (ids["dek"], b"dek"),
    )
    db.execute(
        "INSERT INTO access_envelopes (id, dek_id, user_id, created_by, access_level, encrypted_dek) "
        "VALUES (?, ?, ?, ?, 'read', ?)", (ids["envelope"], ids["dek"], ids["user"], new_ulid(), b"env"),
    )
    client = SyncClient(db, "http://localhost", generate_keypair(), new_ulid())
    try:
        yield db, client, ids
    finally:
        db.close()


def test_an_envelope_naming_another_user_changes_the_desktop_state_hash(vault):
    db, client, ids = vault
    baseline = client._compute_state_hash()
    db.execute("UPDATE access_envelopes SET user_id = :other WHERE id = :envelope", ids)
    assert client._compute_state_hash() != baseline


def test_a_desktop_checkpoint_names_the_new_formula(vault):
    _db, client, _ids = vault
    assert client._checkpoint_record(5, client._compute_state_hash())["state_v"] == 3


def _core_hash(**changes):
    obj = {"id": "01JZZZ0000000000000000000A", "version": 1, "payload_hash": "00" * 32,
           "parent_ref": None, "is_deleted": False, "object_type": "node", "target_user_id": None}
    return sync_core.call("state_hash", objects=[{**obj, **changes}])


def test_the_core_hashes_the_type_and_the_target():
    baseline = _core_hash()
    assert _core_hash(object_type="entry") != baseline
    assert _core_hash(target_user_id="01JUUU0000000000000000000U") != baseline
    with pytest.raises(ValueError, match="target_user_id is missing"):
        sync_core.call("state_hash", objects=[{
            "id": "01JZZZ0000000000000000000A", "version": 1, "payload_hash": "00" * 32,
            "parent_ref": None, "is_deleted": False, "object_type": "node"}])


SCRIPT = """
(async () => {
    const _sodium = sodium;
    const obj = (id, type, target) => ({
        id: id.padEnd(26, '0'), version: 1, is_deleted: 0, parent_ref: null,
        object_type: type, target_user_id: target, payload: Buffer.from(id).toString('base64'),
    });
    const map = (...objs) => Object.fromEntries(objs.map(o => [o.id, o]));
    async function attempt(checkpoint, objects) {
        try {
            checkPulledStateAgainstCheckpoint(checkpoint, { responseSeq: 5, headSeq: 5, gcFloor: 0,
                stateHash: await computeWebStateHash(objects, _sodium),
                liveStateHash: await computeWebStateHash(liveSyncObjects(objects), _sodium) });
            return 'ok';
        } catch (err) {
            return err.message.split(':')[0];
        }
    }
    const held = map(obj('E', 'envelope', 'U'.padEnd(26, '0')));
    const checkpoint = { last_sync_seq: 5, state_v: 3,
                         state_hash: await computeWebStateHash(held, _sodium),
                         live_state_hash: await computeWebStateHash(liveSyncObjects(held), _sodium) };
    return {
        same: await attempt(checkpoint, held),
        retargeted: await attempt(checkpoint, map(obj('E', 'envelope', 'V'.padEnd(26, '0')))),
        retyped: await attempt(checkpoint, map(obj('E', 'dek', 'U'.padEnd(26, '0')))),
        older: await attempt({ ...checkpoint, state_v: 2 }, held),
    };
})()
"""


def test_the_page_s_state_hash_covers_the_type_and_the_target():
    result = _run(["liveSyncObjects", "checkPulledStateAgainstCheckpoint", "computeWebStateHash"], SCRIPT)
    assert result == {
        "same": "ok", "retargeted": "STATE MISMATCH at seq 5", "retyped": "STATE MISMATCH at seq 5",
        "older": "This browser's sync checkpoint is from an older Sezam. Clear the site data and sign in again.",
    }
    assert "state_v: 3," in APP
