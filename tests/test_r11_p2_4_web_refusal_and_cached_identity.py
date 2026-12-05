"""Review 11 R11-P2-4: two of the review's web mutants no test killed.

O12w: webTeamLogRefusal turning any error of the team log pull into a refusal
(log_gone); a network or signature failure then reads as a lost log, and the
forget acts on a log nobody judged lost. Only the pull's own TEAM LOG
MISMATCH (err.teamLogCause) is a refusal; anything else is thrown.

N7b: a sign-in through the keypair cached in this browser taking its identity
from the verify reply (authResp.user_id) instead of the account its keys were
wrapped for; the later identity check then compares the reply with itself.
"""

from __future__ import annotations

from tests.test_review_web import _function, _run_source, pytestmark  # noqa: F401


def test_only_a_team_log_mismatch_is_a_refusal():
    script = """(async () => {
      webLocalTeamLogRefusal = () => null;
      apiFetch = async () => ({ head: null });
      const outcome = async failure => {
        syncWebTeamLog = async () => { throw failure; };
        try {
          const refusal = await webTeamLogRefusal(null);
          return { refusal: refusal && refusal.teamLogCause, lost: Boolean(refusal && refusal.teamLogLost) };
        } catch (err) {
          return { thrown: err.message };
        }
      };
      const mismatch = Object.assign(new Error('TEAM LOG MISMATCH'), { teamLogCause: 'log_gone', teamLogLost: true });
      return {
        network: await outcome(new Error('Failed to fetch')),
        signature: await outcome(new Error('team log record 3: bad signature')),
        mismatch: await outcome(mismatch),
      };
    })()"""
    # The pull's helpers come along (test_review_web._with_helpers); the
    # script replaces the three it reaches.
    result = _run_source(_function("webTeamLogRefusal"), script)
    assert result == {
        "network": {"thrown": "Failed to fetch"},
        "signature": {"thrown": "team log record 3: bad signature"},
        "mismatch": {"refusal": "log_gone", "lost": True},
    }


def test_a_cached_keypair_signs_in_as_the_account_its_keys_are_for():
    script = """(async () => {
      const sodium = { crypto_hash_sha256: () => new Uint8Array(32) };
      signInWithKeypair = async () => ({ user_id: 'ADMIN', key_material_hash: '00'.repeat(32), token: 't' });
      const opened = cached => ({
        keypairBytes: new Uint8Array(1), cachedKeypair: cached, importedBackup: false,
        keypairUserId: 'ME', encryptedKeypairHex: 'ab',
      });
      const cached = await signInWithLoginKeypair('me', opened(true), {}, sodium);
      const fetched = await signInWithLoginKeypair('me', opened(false), {}, sodium);
      return { cached: cached.userId, fetched: fetched.userId };
    })()"""
    helpers = "\n".join(_function(n) for n in ("signInWithLoginKeypair", "bytesToHex", "hexToBytes"))
    helpers += "\nlet signInWithKeypair;\n"
    assert _run_source(helpers, script) == {"cached": "ME", "fetched": "ME"}
