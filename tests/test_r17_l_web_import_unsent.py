"""Review c02cc47 R17-L (web): the forget and the full resync download the
unsent changes (exportWebDirtyObjects), but nothing read that file back. The
import queues again only what this account signed with its current key and
whose payload matches its hash; a delete, a forged or tampered object and one
already queued are skipped. The base is not signed: it counts only when it is
the copy this browser holds now, otherwise the import is a conflict."""

from __future__ import annotations

import json

import pytest

from tests.node_support import node_problem
from tests.test_review_web import WEB_DIRTY_SAVE, _function, _run_source
from tests.test_team_log_web_rekey import _secrets
from tests.team_log_vectors import A, B

SCRIPT = """
    const me = %s, other = %s;
    const sodiumOk = sodium;
    btoa = value => Buffer.from(value, 'binary').toString('base64');
    t = (key, args) => key + (args ? ' ' + JSON.stringify(args) : '');
    let saved = null;
    saveWebDirtyState = async (outbox, conflicts) => { saved = { outbox, conflicts }; };
    webTeamLogTrusted = () => false;
    getUserSigningPks = async () => null;
    state.userId = me.uid;
    state.keypair = { signingSk: hexToBytes(me.signingSk), signingPk: hexToBytes(me.signingPk) };
    const signed = async (fields, keys = me) => {
        const payload = new Uint8Array(64); payload[0] = fields.fill || 1;
        const hash = await sha256hexBytes(payload);
        const sk = state.keypair.signingSk;
        state.keypair.signingSk = hexToBytes(keys.signingSk);
        const sig = signSyncObject(sodiumOk, fields.id, fields.object_type || 'entry', fields.parent_ref || null,
            null, fields.is_deleted || 0, fields.version || 2, hexToBytes(hash));
        state.keypair.signingSk = sk;
        return { id: fields.id, object_type: fields.object_type || 'entry', parent_ref: fields.parent_ref || null,
                 is_deleted: fields.is_deleted || 0, version: fields.version || 2, payload: bytesToBase64(payload),
                 payload_hash: hash, signature: bytesToHex(sig), ...(fields.extra || {}) };
    };
    const ID = n => '01JE00000000000000000000' + String(n).padStart(2, '0');
    const held = { id: ID(2), version: 1, payload_hash: 'c'.repeat(64), is_deleted: 0 };
    state.syncObjects = { [ID(2)]: held, [ID(3)]: { ...held, id: ID(3) } };
    state.outbox = { [ID(7)]: { id: ID(7) } };
    state.syncConflicts = {};
    const tampered = await signed({ id: ID(4) });
    tampered.payload = bytesToBase64(new Uint8Array(64).fill(9));
    // R11-P1-3: parent_ref is signed; an edited one moves nothing.
    const moved = await signed({ id: ID(9), parent_ref: ID(1) });
    moved.parent_ref = ID(2);
    const objects = [
        await signed({ id: ID(1), extra: { access_level: 'admin', write_policy: 'shared', base_version: 5 } }),   // new here
        await signed({ id: ID(2), extra: { base_version: 1, base_payload_hash: 'c'.repeat(64) } }),
        await signed({ id: ID(3), extra: { base_version: 1, base_payload_hash: 'd'.repeat(64) } }),
        tampered,
        moved,
        await signed({ id: ID(5) }, other),
        await signed({ id: ID(6), is_deleted: 1 }),
        await signed({ id: ID(7) }),
        await signed({ id: ID(8), object_type: 'dek' }),
    ];
    const counts = await importWebUnsentChangesLocked(JSON.stringify({ reason: 'full_resync', objects }), sodiumOk);
    let notExport = null;
    try { await importWebUnsentChangesLocked('{"objects": 1}', sodiumOk); } catch (err) { notExport = err.message; }
    return {
        counts,
        queued: Object.keys(saved.outbox).filter(id => id !== ID(7)).sort(),
        new_fields: Object.keys(saved.outbox[ID(1)]).sort(),
        base_kept: [saved.outbox[ID(2)].base_version, saved.outbox[ID(2)].base_payload_hash === 'c'.repeat(64)],
        conflict: Object.keys(saved.conflicts),
        // R13 i16: the queue holds the conflict's change too, over no copy of the server's.
        conflict_queued: saved.outbox[ID(3)]?.payload_hash === saved.conflicts[ID(3)]?.local_object.payload_hash,
        conflict_base: [saved.outbox[ID(3)]?.base_version,
                        ['c', 'd'].some(c => saved.outbox[ID(3)]?.base_payload_hash === c.repeat(64))],
        conflict_server: saved.conflicts[ID(3)]?.server_object.payload_hash === 'c'.repeat(64),
        not_export: notExport,
    };
"""

NAMES = ["importWebUnsentChangesLocked", "verifyObjectSignature", "signedObjectMessage", "idBytes26",
         "signSyncObject", "sha256hexBytes", "bytesToBase64", "hexToBytes",
         # R11-P0-1: a key only when this account's KEK opens it (ID(8) is no key wrap).
         "webKekOpensKey", "unwrapDEK", "base64ToBytes",
         # R12-N4: the file parsed once; a key of a former KEK re-wrapped.
         "parseWebUnsentFile", "unsentSignedFields", "kekOpensKey", "webOneKeyPayload", "sealingDekId",
         "buildSignedSyncObject", "wrapDEK", "bytesToHex",
         # Review 13 of 06c2adf (4): an earlier key of this account counts too.
         "unsentSignedByAccount", "webLogMemberSigningPks",
         # Package 3.2: the keys the texts lie under come with the file.
         "unsentFileKeys", "payloadDekId", "isEncryptedEnvelope"]


@pytest.mark.skipif(node_problem() is not None, reason="node is needed for app.js")
def test_the_import_queues_only_what_this_account_signed():
    # The key-wrap header: without it unwrapDEK throws, and only a "cannot be decrypted" counts as no key (R12).
    helpers = ("var MAX_UNSENT_IMPORT_CHARS = 64 * 1024 * 1024, ENVELOPE_ALG = 1, SCHEMA_VERSION = 1;\n"
               "var UNSENT_SIGNED_FIELDS = ['id', 'object_type', 'parent_ref', 'target_user_id', 'is_deleted', "
               "'version', 'payload', 'payload_hash', 'signature'];\n"
               + "\n".join(_function(n) for n in NAMES + WEB_DIRTY_SAVE))
    me = {**_secrets(B), "uid": B.uid}
    got = _run_source(helpers, "(async () => {" + SCRIPT % (json.dumps(me), json.dumps(_secrets(A))) + "\n})()")
    first, second, third = (f"01JE00000000000000000000{n:02d}" for n in (1, 2, 3))
    # ID(8), a key no KEK opens, is also named as a key left out (R12-N4).
    assert got["counts"] == {"queued": 2, "conflicted": 1, "skipped": 6, "keys_left": 1}
    assert got["queued"] == [first, second, third]
    # Only the signed fields: no level, no write_policy (R11-P1-3), no unsigned base for a copy not held here.
    assert got["new_fields"] == sorted(["id", "object_type", "parent_ref", "is_deleted", "version",
                                        "payload", "payload_hash", "signature"])
    assert got["base_kept"] == [1, True]
    assert got["conflict"] == [third] and got["conflict_server"]
    assert got["conflict_queued"] and got["conflict_base"] == [1, False]
    assert got["not_export"] == "sync.import_unsent_not_export"


DAMAGED = """
    const me = %s;
    const sodiumOk = sodium;
    btoa = value => Buffer.from(value, 'binary').toString('base64');
    // The browser's atob is strict: a DOMException named InvalidCharacterError.
    atob = value => {
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value)) throw Object.assign(new Error('Invalid character'),
                                                                       { name: 'InvalidCharacterError' });
        return Buffer.from(value, 'base64').toString('binary');
    };
    let saved = null;
    saveWebDirtyState = async (outbox, conflicts) => { saved = { outbox, conflicts }; };
    state.userId = me.uid;
    state.keypair = { signingSk: hexToBytes(me.signingSk), signingPk: hexToBytes(me.signingPk) };
    state.kek = sodiumOk.randombytes_buf(32);
    state.syncObjects = {}; state.outbox = {}; state.syncConflicts = {};
    const ID = n => '01JE00000000000000000000' + String(n).padStart(2, '0');
    const payload = new Uint8Array(64); payload[0] = 1;
    const hash = await sha256hexBytes(payload);
    const entry = { id: ID(1), object_type: 'entry', parent_ref: null, is_deleted: 0, version: 2,
                    payload: bytesToBase64(payload), payload_hash: hash,
                    signature: bytesToHex(signSyncObject(sodiumOk, ID(1), 'entry', null, null, 0, 2, hexToBytes(hash))) };
    const badKeyId = new Uint8Array(80); badKeyId.set([ENVELOPE_ALG, SCHEMA_VERSION, BLOB_KIND.DEK_WRAP]);
    const dek = (n, body) => ({ id: ID(n), object_type: 'dek', parent_ref: null, is_deleted: 0, version: 1,
                                payload: body, payload_hash: 'a'.repeat(64), signature: '00'.repeat(64) });
    // A damaged file: a key that is no base64 and one whose key ID is no ULID.
    const file = JSON.stringify({ reason: 'full_resync',
        objects: [dek(2, '%%%%not base64%%%%'), dek(3, bytesToBase64(badKeyId)), entry] });
    const counts = await importWebUnsentChangesLocked(file, sodiumOk);
    // A fault of the page itself (here: no AEAD) is no "key that does not open" and stops the import.
    const real = sodiumOk.crypto_aead_xchacha20poly1305_ietf_decrypt;
    delete sodiumOk.crypto_aead_xchacha20poly1305_ietf_decrypt;
    const good = new Uint8Array(80); good.set([ENVELOPE_ALG, SCHEMA_VERSION, BLOB_KIND.DEK_WRAP]);
    good.set(new TextEncoder().encode(ID(9)), 3);
    let fault = null;
    try {
        await importWebUnsentChangesLocked(JSON.stringify({ reason: 'full_resync', objects: [dek(4, bytesToBase64(good))] }),
                                           sodiumOk);
    } catch (err) { fault = err.constructor.name; }
    sodiumOk.crypto_aead_xchacha20poly1305_ietf_decrypt = real;
    return { counts, queued: Object.keys(saved?.outbox || {}), fault };
"""


@pytest.mark.skipif(node_problem() is not None, reason="node is needed for app.js")
def test_a_damaged_key_in_the_file_is_left_out_and_the_rest_is_imported():
    """R12 (be4f932 narrowed kekOpensKey): a key wrap the file damaged or forged
    is a key that does not open: it and what it seals stay out, the rest of
    the user's unsent changes are imported. It runs before any signature
    check, so an abort here would let one bad object block the whole file."""
    helpers = ("var MAX_UNSENT_IMPORT_CHARS = 64 * 1024 * 1024, ENVELOPE_ALG = 1, SCHEMA_VERSION = 1, "
               "BLOB_KIND = { DEK_WRAP: 6 };\n"
               "var UNSENT_SIGNED_FIELDS = ['id', 'object_type', 'parent_ref', 'target_user_id', 'is_deleted', "
               "'version', 'payload', 'payload_hash', 'signature'];\n"
               + "\n".join(_function(n) for n in NAMES + WEB_DIRTY_SAVE + ["buildAAD", "unpadPlaintext"]))
    got = _run_source(helpers, "(async () => {" + DAMAGED % json.dumps({**_secrets(B), "uid": B.uid}) + "\n})()")
    assert got["counts"] == {"queued": 1, "conflicted": 0, "skipped": 2, "keys_left": 2}
    assert got["queued"] == ["01JE0000000000000000000001"]
    assert got["fault"] == "TypeError"
