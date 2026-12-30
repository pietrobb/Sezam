"""The page's own functions in node: a browser that followed one team log meets
another one, and its person makes it forget the first.

Moved here from a file that goes with the old recovery after a loss (package X).
"Forget" itself goes in P2; what is left then is the browser that refuses.
"""

from __future__ import annotations

import json

from tests.team_log_vectors import B, D, Log
from tests.test_review_web import _function, _run_source
from tests.test_team_log_web_rekey import FUNCTIONS, TEAMLOG_JS, _secrets
from tests.test_web_old_kek_records import FAKE_IDB

EXTRA = [
    "webPinnedTeamGenesis", "forgetWebTeamLogPinLocked", "webTeamLogRefusal", "loadWebLocalStateLocked",
    "loadSyncCheckpoint", "saveSyncCheckpoint", "syncCheckpointRecordId", "syncCheckpointAAD",
]
OLD = Log().genesis().member(B)
NEW = Log().genesis(D)


def _run(script: str):
    prelude = FAKE_IDB + f"""
      const TL = globalThis.SezamTeamLog;
      const OLD = {json.dumps(OLD.records)};
      const NEW = {json.dumps(NEW.records)};
      const me = {json.dumps(_secrets(B))};
      state.userId = {json.dumps(B.uid)};
      state.kek = newKek;
      globalThis.currentPasswordProof = async p => (p === 'pw' ? 'ab' : null);
      state.sessionSerial = 1;
      state.keypair = {{ signingSk: hexToBytes(me.signingSk), signingPk: hexToBytes(me.signingPk),
                        encryptionSk: hexToBytes(me.encryptionSk) }};
      t = (key, args) => key + (args ? ' ' + JSON.stringify(args) : '');
      const old = {{ records: OLD, team: TL.replay(OLD, sodium) }};
      const fresh = TL.replay(NEW, sodium);
      const want = old.team.genesisHash;
      const pull = async () => {{
        apiFetch = async () => ({{ head: teamLogPin(fresh), records: NEW }});
        try {{
          const got = await syncWebTeamLog(teamLogPin(fresh), state.teamLog, state.syncCheckpoint?.team_log, sodium);
          return got.team.genesisHash === fresh.genesisHash;
        }} catch (err) {{ return err.message; }}
      }};
      const forget = async typed => {{
        try {{ return await forgetWebTeamLogPinLocked(typed, 'pw', 1, sodium); }} catch (err) {{ return err.message; }}
      }};
      // This browser followed and confirmed the old log.
      state.teamLog = old;
      await saveConfirmedTeamGenesis(want, sodium);
      state.syncCheckpoint = {{ last_sync_seq: 3, state_hash: 'a'.repeat(64), team_log: teamLogPin(old.team),
                               timestamp: 1 }};
      await saveSyncCheckpoint(state.syncCheckpoint, sodium);
      state.syncCheckpointLoaded = true;
    """
    helpers = (TEAMLOG_JS + "\nvar ENVELOPE_ALG = 1, SCHEMA_VERSION = 1, TEAM_LOG_PAGES = 1000, "
               "FORGET_PIN_MIN_CHARS = 16, BLOB_KIND = { NODE_META: 1 };\n"
               + "\n".join(_function(n) for n in FUNCTIONS + EXTRA))
    return _run_source(helpers, "(async () => {" + prelude + script + "\n})()")
