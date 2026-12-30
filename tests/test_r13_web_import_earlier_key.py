"""Review 13 of 06c2adf, item 4 (web): a file of unsent changes saved before an
identity rotation imported nothing ("queued 0, skipped 1"): the signature was
checked only against today's key. An earlier key the trusted team log or the
account's verified key ring names for this account counts too, and the object
is signed again with today's key before it is queued (the server takes only
that one). A key the account never had still verifies nothing."""

from __future__ import annotations

import json

import pytest

from tests.node_support import node_problem
from tests.test_r17_l_web_import_unsent import NAMES
from tests.test_review_web import APP, WEB_DIRTY_SAVE, _function, _run_source
from tests.team_log_vectors import A, B
from tests.test_team_log_web_rekey import _secrets

SCRIPT = """
    const me = %s, earlier = %s;
    const sodiumOk = sodium;
    btoa = value => Buffer.from(value, 'binary').toString('base64');
    let saved = null;
    saveWebDirtyState = async (outbox, conflicts) => { saved = { outbox, conflicts }; };
    const stranger = sodiumOk.crypto_sign_keypair();
    const ID = n => '01JE00000000000000000000' + String(n).padStart(2, '0');
    const signed = async (id, sk) => {
        const payload = new Uint8Array(64); payload[0] = 7;
        const hash = await sha256hexBytes(payload);
        state.keypair.signingSk = sk;
        const sig = signSyncObject(sodiumOk, id, 'entry', null, null, 0, 2, hexToBytes(hash));
        state.keypair.signingSk = hexToBytes(me.signingSk);
        return { id, object_type: 'entry', parent_ref: null, is_deleted: 0, version: 2,
                 payload: bytesToBase64(payload), payload_hash: hash, signature: bytesToHex(sig) };
    };
    const run = async (how) => {
        saved = null;
        state.userId = me.uid;
        state.keypair = { signingSk: hexToBytes(me.signingSk), signingPk: hexToBytes(me.signingPk) };
        state.syncObjects = {}; state.outbox = {}; state.syncConflicts = {};
        state.teamLog = null;
        webTeamLogTrusted = () => how === 'log';
        getUserSigningPks = async () => how === 'ring' ? [hexToBytes(me.signingPk), hexToBytes(earlier.signingPk)] : null;
        if (how === 'log') {
            globalThis.SezamTeamLog = { parseBody: JSON.parse };
            state.teamLog = { team: { members: { [me.uid]: { signingPk: me.signingPk } } }, records: [
                { body: JSON.stringify({ type: 'member.add', data: { user_id: me.uid, signing_pk: earlier.signingPk } }) },
                { body: JSON.stringify({ type: 'member.keys', data: { user_id: me.uid, signing_pk: me.signingPk } }) },
            ] };
        }
        const objects = [await signed(ID(1), hexToBytes(earlier.signingSk)), await signed(ID(2), stranger.privateKey)];
        const counts = await importWebUnsentChangesLocked(JSON.stringify({ reason: 'full_resync', objects }), sodiumOk);
        const queued = saved ? saved.outbox[ID(1)] : null;
        return {
            counts,
            queued: Object.keys(saved?.outbox || {}),
            resigned: !!queued && verifyObjectSignature(queued, hexToBytes(me.signingPk), sodiumOk),
            fields: queued ? Object.keys(queued).sort() : [],
        };
    };
    return { none: await run('none'), ring: await run('ring'), log: await run('log') };
"""


@pytest.mark.skipif(node_problem() is not None, reason="node is needed for app.js")
def test_an_earlier_key_of_this_account_imports_and_is_signed_again():
    helpers = ("var MAX_UNSENT_IMPORT_CHARS = 64 * 1024 * 1024, ENVELOPE_ALG = 1, SCHEMA_VERSION = 1;\n"
               "var UNSENT_SIGNED_FIELDS = ['id', 'object_type', 'parent_ref', 'target_user_id', 'is_deleted', "
               "'version', 'payload', 'payload_hash', 'signature'];\n"
               # Only what app.js has: on the code before, the import runs as it
               # was and its counts show the refusal (not a missing helper).
               + "\n".join(_function(n) for n in NAMES + WEB_DIRTY_SAVE if f"function {n}(" in APP))
    me = {**_secrets(B), "uid": B.uid}
    got = _run_source(helpers, "(async () => {" + SCRIPT % (json.dumps(me), json.dumps(_secrets(A))) + "\n})()")
    first = "01JE0000000000000000000001"
    # Before: today's key only, so the file of the rotated account imported nothing.
    assert got["none"]["counts"] == {"queued": 0, "conflicted": 0, "skipped": 2, "keys_left": 0}
    for how in ("ring", "log"):
        assert got[how]["counts"] == {"queued": 1, "conflicted": 0, "skipped": 1, "keys_left": 0}, how
        assert got[how]["queued"] == [first], how
        assert got[how]["resigned"], how
        assert "write_policy" not in got[how]["fields"] and "access_level" not in got[how]["fields"], how
