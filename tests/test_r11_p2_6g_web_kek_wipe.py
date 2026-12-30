"""Review 11 part 5.6 (R11-P2-6g, W6): the page wipes a KEK it no longer needs.

* a new password put the new KEK into state.kek and left the old one in
  memory unwiped (then publishWebTeamAnchorLocked, now takeOverWebPassword).
* handleOrgRecovery signs in with the recovered keypair and KEK before it
  re-wraps anything; a failure after that (a pull, a re-wrap, the server)
  ended in its catch with the token, the recovered KEK and the keypair still
  in state on the login screen.
"""

from __future__ import annotations

from tests.test_review_web import _run, pytestmark  # noqa: F401

TAKE_OVER = """
  t = key => key;
  state.userId = 'ME'; state.username = 'me'; state.sessionSerial = 1; state.keyEpoch = 3;
  state.keypair = {}; state.syncObjects = {};
  const oldKek = new Uint8Array(32).fill(7);
  state.kek = oldKek;
  withWebDirtyStateLock = async (_id, run) => run();
  webDirtyStateRecordId = () => 'dirty_state:ME';
  webRecordsSealedAgain = async () => ({ put: [], from: [] });
  idbKeysRequest = async () => null;
  announceWebKeypair = () => {};
  rememberWebKdfState = async () => {};
  await takeOverWebPassword({ kek: new Uint8Array(32).fill(9), kdf: {}, bundle: 'ab', genesis: null,
                              preAnchor: null, epoch: 4, objects: [] }, 1, sodium);
  return { old: [...oldKek], now: [...state.kek], epoch: state.keyEpoch };
"""


def test_a_new_password_wipes_the_old_kek():
    out = _run(["takeOverWebPassword"], f"(async () => {{ {TAKE_OVER} }})()")
    assert out == {"old": [0] * 32, "now": [9] * 32, "epoch": 4}


RECOVERY_STUBS = """
  t = (key, args) => key;
  const el = () => ({ value: '', textContent: '', disabled: false, remove() {},
                     classList: { add() {}, remove() {} } });
  const els = {
    'recovery-share-0': { ...el(), value: '1:' + 'aa'.repeat(32) },
    'recovery-new-password': { ...el(), value: 'a new long password' },
    'recovery-confirm-password': { ...el(), value: 'a new long password' },
  };
  document.getElementById = id => els[id] || (els[id] = el());
  meetsNewPasswordPolicy = () => true;
  ensureSodium = async () => sodium;
  clearSensitiveDom = () => {};
  shamirReconstruct = () => new Uint8Array(32).fill(3);
  const wrapKey = new Uint8Array(32).fill(4);
  const recoveredKek = new Uint8Array(32).fill(5);
  const nonce = new Uint8Array(24);
  const sealed = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(recoveredKek, new Uint8Array(1), null, nonce, wrapKey);
  const blob = new Uint8Array(24 + sealed.length); blob.set(sealed, 24);
  fetchOrgRecoveryBlob = async () => ({
    recoveryKeys: { wrapKey, aad: new Uint8Array(1), signing: { privateKey: new Uint8Array(64) } },
    blobResp: { ok: true, json: async () => ({ wrapped_kek: bytesToHex(blob) }) },
  });
  signAuthChallenge = () => new Uint8Array(64);
  apiFetch = async path => ({
    '/api/org-recovery/challenge': { challenge: 'c' },
    '/api/org-recovery/keypair': { encrypted_keypair: '00', user_id: 'ME', username: 'me' },
    '/api/auth/challenge': { challenge: 'c' },
    '/api/auth/verify': { token: 'TOKEN', user_id: 'ME', is_admin: false },
  })[path];
  decryptLoginKeypair = () => ({ keypairBytes: new Uint8Array(96).fill(6), confirmedGenesis: null, preAnchor: null });
  mergePreAnchor = a => a;
  loadPreAnchorHistory = async () => null;
  signedInUserId = (resp, id) => id;
  pullAndBuildTree = async () => { throw new Error('the server went away'); };
  state.sodium = sodium;
  KeyEpochChangedError = class extends Error {};
  _jwtRefreshTimer = null;
  _openPasswordDialog = null;
"""


def test_a_failed_org_recovery_leaves_no_token_kek_or_keypair():
    script = RECOVERY_STUBS + """
      await handleOrgRecovery(1, 1);
      return {
        token: state.token ?? null, kek: state.kek ?? null, keypair: state.keypair ?? null,
        error: els['org-recovery-error'].textContent,
      };
    """
    out = _run(["handleOrgRecovery", "resetSession"], f"(async () => {{ {script} }})()")
    assert out["error"] == "recovery.failed"
    assert out == {"token": None, "kek": None, "keypair": None, "error": "recovery.failed"}
