"""Review 12 of d70aba5, N5: what the page saves of its own before it takes a
restored server's state (saveWebServerTakeover).

It told its own copies by ``signature_user_id || owner_id``, but a copy it
holds keeps the verified signer as ``signer`` (syncObjectRecord): the owner
decided. A member's own edit of an admin's item in a team folder (owner the
admin) was no copy of its own and was not saved; the restored server lost it
for good. And it verified the copy with the current key only: after an
identity rotation every copy signed with the former key was left out.

Now a copy is this account's when its verified signer is this account, and
the file carries it signed with the current key, which the import asks for.
"""

from __future__ import annotations

from tests.test_review_web import _run, pytestmark  # noqa: F401

USER, ADMIN = ("01H" + "Z" * 22 + end for end in "AB")
EDIT, ROTATED, THEIRS = ("01J" + "0" * 22 + end for end in "ERT")

SCRIPT = """(async () => {
    const old = sodium.crypto_sign_keypair(), cur = sodium.crypto_sign_keypair();
    state.userId = %(user)r;
    state.keypair = { signingPk: cur.publicKey, signingSk: cur.privateKey };
    const record = (id, owner, signer, key, version) => {
        const payload = sodium.to_base64(sodium.from_string('copy ' + id), sodium.base64_variants.ORIGINAL);
        const obj = {
            id, object_type: 'entry', owner_id: owner, parent_ref: null, target_user_id: null,
            is_deleted: 0, version, payload,
            payload_hash: bytesToHex(sodium.crypto_hash_sha256(sodium.from_base64(payload, sodium.base64_variants.ORIGINAL))),
            signature_user_id: signer,
        };
        obj.client_signature = bytesToHex(sodium.crypto_sign_detached(signedObjectMessage(obj), key));
        return syncObjectRecord(obj);  // as the page holds a verified copy
    };
    state.serverTakeover = { held: {
        // This account's edit (v2) of the admin's item; the server holds v1.
        [%(edit)r]: record(%(edit)r, %(admin)r, %(user)r, cur.privateKey, 2),
        // This account's item, signed before its identity rotation.
        [%(rotated)r]: record(%(rotated)r, %(user)r, %(user)r, old.privateKey, 1),
        // The admin's own copy: not this account's to save.
        [%(theirs)r]: record(%(theirs)r, %(admin)r, %(admin)r, old.privateKey, 1),
    } };
    state.outbox = {}; state.syncConflicts = {};
    let saved = [];
    globalThis.exportWebDirtyObjects = objects => { saved = objects; };
    globalThis.saveWebDirtyState = async () => {};
    globalThis.ensureSodium = async () => sodium;
    globalThis.UNSENT_SIGNED_FIELDS = ['id', 'object_type', 'parent_ref', 'target_user_id', 'is_deleted',
        'version', 'payload', 'payload_hash', 'signature'];
    await saveWebServerTakeover([{ id: %(edit)r, version: 1, payload_hash: 'aa' }]);
    return Object.fromEntries(saved.map(o => [o.id, verifyObjectSignature(o, cur.publicKey, sodium)]));
})()""" % {"user": USER, "admin": ADMIN, "edit": EDIT, "rotated": ROTATED, "theirs": THEIRS}


def test_the_page_saves_its_own_edits_and_copies_of_a_former_key():
    saved = _run(["saveWebServerTakeover", "lostByServer", "syncObjectRecord", "verifyObjectSignature"], SCRIPT)
    # Each saved, and signed so that the import (current key) takes it back.
    assert saved == {EDIT: True, ROTATED: True}, saved
