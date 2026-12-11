"""Probe: a web unsent-changes file exported before an identity rotation
(another device rotated this account's signing key) imports nothing."""
import json
from tests.test_review_web import WEB_DIRTY_SAVE, _function, _run_source
from tests.test_team_log_web_rekey import _secrets
from tests.team_log_vectors import A, B
from tests.test_r17_l_web_import_unsent import NAMES

SCRIPT = """
    const before = %s, after = %s;
    const sodiumOk = sodium;
    btoa = value => Buffer.from(value, 'binary').toString('base64');
    t = (key, args) => key;
    let saved = null;
    saveWebDirtyState = async (outbox, conflicts) => { saved = { outbox, conflicts }; };
    state.userId = before.uid;
    state.kek = sodiumOk.randombytes_buf(32);
    state.syncObjects = {}; state.outbox = {}; state.syncConflicts = {};
    // export time: the account's signing key is 'before'
    state.keypair = { signingSk: hexToBytes(before.signingSk), signingPk: hexToBytes(before.signingPk) };
    const ID = n => '01JE00000000000000000000' + String(n).padStart(2, '0');
    const payload = new Uint8Array(64); payload[0] = 1;
    const hash = await sha256hexBytes(payload);
    const entry = { id: ID(1), object_type: 'entry', parent_ref: null, is_deleted: 0, version: 2,
                    payload: bytesToBase64(payload), payload_hash: hash,
                    signature: bytesToHex(signSyncObject(sodiumOk, ID(1), 'entry', null, null, 0, 2, hexToBytes(hash))) };
    const file = JSON.stringify({ reason: 'full_resync', objects: [entry] });
    // identity rotation taken over from another device: same account, new signing key
    state.keypair = { signingSk: hexToBytes(after.signingSk), signingPk: hexToBytes(after.signingPk) };
    const counts = await importWebUnsentChangesLocked(file, sodiumOk);
    return { counts };
"""

def test_probe():
    helpers = ("var MAX_UNSENT_IMPORT_CHARS = 64 * 1024 * 1024, ENVELOPE_ALG = 1, SCHEMA_VERSION = 1;\n"
               "var UNSENT_SIGNED_FIELDS = ['id', 'object_type', 'parent_ref', 'target_user_id', 'is_deleted', "
               "'version', 'payload', 'payload_hash', 'signature'];\n"
               + "\n".join(_function(n) for n in NAMES + WEB_DIRTY_SAVE))
    before = {**_secrets(B), "uid": B.uid}
    after = {**_secrets(A), "uid": B.uid}
    got = _run_source(helpers, "(async () => {" + SCRIPT % (json.dumps(before), json.dumps(after)) + "\n})()")
    print("RESULT", got)
