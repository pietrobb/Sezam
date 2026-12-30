"""Review a159e97 H4 (web).

unauthorizedWrites only kept a forged folder out of view. The admin's
re-key and the successor sweep sealed and signed state.syncObjects as it was,
so a folder a server-made account ('Eve') wrote directly below the admin's
root came back as the admin's own signed v2, which every client then trusted.
Eve signing one envelope also made her an 'admin' there (capability run 196,
desktop 7a9840b). And the web re-key sealed the new key to every holder of an
envelope on the old one, whoever signed it (desktop D1 / reseal_key_row).

ROOT_CAUSE_PLAN S6.4: a vault without a team log is one account's, so here
(no log) nothing another account signed shows or is signed again, and no
re-key runs; with a log, test_team_log_web_rekey.py.
"""

from __future__ import annotations

from tests.test_review_web import _run, pytestmark  # noqa: F401

SEAL = ["writesNotToSeal", "unauthorizedWrites", "webOneKeyPayload", "sealingDekId", "isEncryptedEnvelope"]
REKEY = ["buildWebRekeyBatch", "webLostSuccessors", "webRemovedAndBack", "generateULID", "removalArchiveId", "teamLogRefusedError", *SEAL]
SWEEP = ["resealOwnWritesUnderSuccessors", "withWebBase", "webBase", "webServerCopyOf", "syncPayloadBytes", "assertSyncObjectFits", *SEAL]

STATE = r"""
  var ENVELOPE_ALG = 1, SCHEMA_VERSION = 1, MAX_OBJECT_PAYLOAD_BYTES = 1048576, BLOB_KIND = { NODE_META: 1 };
  const OLD = '01JF0000000000000000000000';
  const rec = (id, object_type, parent_ref, signer, extra = {}) => ({
    id, object_type, parent_ref, signer, owner_id: signer, version: 1, is_deleted: 0, payload: '', ...extra });
  const env = (id, user, signer) => rec(id, 'envelope', OLD, signer,
                                        { target_user_id: user, access_level: 'read' });
  state.userId = 'ADMIN';
  state.isAdmin = true;
  state.kek = new Uint8Array(32);
  state.keypair = { encryptionSk: new Uint8Array(32) };
  state.deks = { [OLD]: new Uint8Array(32).fill(7) };
  state.syncObjects = Object.fromEntries([
    rec('ROOT', 'node', null, 'ADMIN'),
    rec(OLD, 'dek', 'ROOT', 'ADMIN', { scope: 'root' }),
    rec('TEAM', 'node', 'ROOT', 'ADMIN'),
    rec('ITEM', 'entry', 'TEAM', 'CAROL'),
    // Eve, an account the server made: one envelope she signed made her an
    // 'admin'; her folder directly below the admin's root, with an item.
    env('E_EVE', 'EVE', 'EVE'),
    rec('FORGED', 'node', 'ROOT', 'EVE'),
    rec('FORGED_ITEM', 'entry', 'FORGED', 'EVE'),
    // Below a folder the server withholds (or that never was).
    rec('ORPHAN', 'node', 'GONE', 'EVE'),
    rec('ORPHAN_ITEM', 'entry', 'ORPHAN', 'EVE'),
    rec('OWN_ORPHAN', 'entry', 'GONE', 'ADMIN'),
    env('E_BOB', 'BOB', 'ADMIN'), env('E_CAROL', 'CAROL', 'ADMIN'),
  ].map(o => [o.id, o]));
"""

REKEY_SCRIPT = STATE + r"""
  apiFetch = async () => ['ADMIN', 'CAROL', 'EVE'].map(id => ({ id, status: 'active' }))
                           .concat([{ id: 'BOB', status: 'revoked' }]);
  wrapDEK = () => new Uint8Array(72);
  wrapDEKWithKey = () => new Uint8Array(72);
  encryptedPayloadDekId = () => OLD;
  decryptEnvelope = () => ({ name: 'x' });
  decryptEntryPayload = () => ({ name: 'x' });
  encryptEnvelope = () => new Uint8Array(60);
  encryptEntryPayload = () => new Uint8Array(60);
  getVerifiedEncryptionPkForRekey = async () => sodium.crypto_box_keypair().publicKey;
  buildSignedSyncObject = async (_s, meta) => meta;
  loadWebWriteGrants = async () => new Set();
  saveWebWriteGrants = async () => {};
  (async () => {
    const batch = await buildWebRekeyBatch('BOB', sodium);
    return {
      resealed: batch.objects.filter(o => ['node', 'entry'].includes(o.object_type)).map(o => o.id).sort(),
      sealed: batch.objects.filter(o => o.object_type === 'envelope' && !o.is_deleted)
                           .map(o => o.target_user_id).sort(),
      not_resealed: batch.not_resealed,
    };
  })()
"""


def test_without_a_log_the_web_makes_no_rekey():
    """S6.4: without a team log nobody is admin here (the server's is_admin is
    unsigned), so no re-key signs anything again, Eve's folder included."""
    script = REKEY_SCRIPT.replace("const batch = await buildWebRekeyBatch('BOB', sodium);",
                                  "try { await buildWebRekeyBatch('BOB', sodium); } catch (err) { return err.refusal; }")
    assert _run(REKEY, script) == "this account is not an admin in the team log"


def test_the_successor_sweep_reseals_only_this_accounts_writes():
    script = STATE + r"""
      ensureSodium = async () => sodium;
      state.outbox = {}; state.syncConflicts = {};
      state.kekDekIds = [OLD];
      retiredFolderDekIds = () => new Set([OLD]);
      payloadDekId = obj => (['node', 'entry'].includes(obj.object_type) ? OLD : null);
      const pushed = [];
      resealUnderFolderSuccessor = async held => ({ ...held });
      assertTeamLogAllowsWrite = () => {};
      postWebObjects = async objects => { pushed.push(...objects.map(o => o.id)); };
      (async () => { await resealOwnWritesUnderSuccessors(); return pushed.sort(); })()
    """
    # Before: FORGED and FORGED_ITEM came back admin-signed; S6.4: without a
    # log Carol's item is another account's too, not this one's to sign.
    assert _run(SWEEP, script) == ["OWN_ORPHAN", "ROOT", "TEAM"]


ANOTHER_ACCOUNTS = ["FORGED", "FORGED_ITEM", "ITEM", "ORPHAN", "ORPHAN_ITEM"]


def test_without_a_log_nothing_another_account_signed_shows():
    """The display filter (capability run 196; S6.4: one account without a log)."""
    script = STATE + "[...unauthorizedWrites(state.syncObjects, 'ADMIN')].sort()"
    assert _run(SEAL, script) == ANOTHER_ACCOUNTS


def test_a_write_envelope_makes_no_writer_without_a_log():
    """An envelope's access_level is unsigned; only a team log gives write."""
    script = STATE + r"""
      state.syncObjects.E_EVE = { ...state.syncObjects.E_EVE, signer: 'ADMIN', owner_id: 'ADMIN',
                                  access_level: 'write' };
      [...unauthorizedWrites(state.syncObjects, 'ADMIN')].sort()
    """
    assert _run(SEAL, script) == ANOTHER_ACCOUNTS
