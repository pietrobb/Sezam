"""The web key store's rules (plan WP8, R1; review C5, C7, C10): no new authority.

The kept keys of tests/test_r13_web_key_store.py add material, never power:
- each use is the shared core's held_key_use against the confirmed log; a
  key kept under one folder.key record (genesis, folder, author) is inert
  under a log that names the id with another author (a fork) - mutant WB5;
- the provenance is in the AEAD's associated data: a record whose binding is
  edited in IndexedDB opens nothing - mutant WB6;
- other bytes under a kept id are kept beside it quarantined, never used, and
  the record kept first does not change (review C7);
- a record under another KEK opens nothing until the old KEK seals it again.
"""

from __future__ import annotations

from tests.test_review_web import _run, pytestmark  # noqa: F401
from tests.test_web_old_kek_records import FAKE_IDB

FUNCTIONS = [
    "syncCoreTeam", "idbKeysRequest", "listSetAsideRecords", "keepWebKeys", "webKeysFromStore",
    "rewrapWebKeysOfOldKek", "webKeyStoreKekId",
]

SETUP = FAKE_IDB + """
  state.kek = newKek;
  // A folder.key record by the admin A (gen 0 of folder F): the log names K.
  const log = author => ({ genesisHash: 'G', dekIndex: { K: ['F', 0] }, folders: { F: [['K', author]] } });
  globalThis.SezamTeamLog = { mayHoldKey: () => true };
  const key = sodium.randombytes_buf(32);
  const other = sodium.randombytes_buf(32);
  const hex = k => k ? bytesToHex(k) : null;
  const opens = async team => hex((await webKeysFromStore(team, sodium)).K);
"""


def _go(script: str) -> dict:
    return _run(FUNCTIONS, f"(async () => {{ {SETUP}\n{script} }})()")


def test_a_key_kept_under_one_record_is_inert_under_a_log_naming_another_author():
    result = _go("""
      await keepWebKeys([['K', key, 'envelope']], log('A'), sodium);
      return { honest: await opens(log('A')), fork: await opens(log('E')), none: await opens(null),
               want: hex(key) };
    """)
    assert result["honest"] == result["want"]
    assert result["fork"] is None, "a key kept under the admin's record opened under a forger's"
    assert result["none"] is None, "a bound key opened with no confirmed log"


def test_an_edited_binding_opens_nothing():
    result = _go("""
      await keepWebKeys([['K', key, 'envelope']], log('E'), sodium);
      const [id] = [...records.keys()].filter(k => k.startsWith('key_store:'));
      records.set(id, { ...records.get(id), author: 'A' });  // raw IndexedDB access, no page
      return { edited: await opens(log('A')) };
    """)
    assert result == {"edited": None}


def test_other_bytes_under_a_kept_id_are_quarantined_beside_it():
    result = _go("""
      await keepWebKeys([['K', key, 'envelope']], log('A'), sodium);
      state.webKeyStoreKept = {};  // another session
      await keepWebKeys([['K', other, 'envelope']], log('A'), sodium);
      const rows = [...records.values()].filter(r => r.id.startsWith('key_store:'))
        .map(r => [r.id.includes('#'), r.state]).sort();
      return { rows, open: await opens(log('A')), want: hex(key) };
    """)
    assert result["rows"] == [[False, "held"], [True, "quarantined"]]
    assert result["open"] == result["want"]


def test_a_record_under_another_kek_opens_only_once_the_old_kek_seals_it_again():
    result = _go("""
      state.kek = oldKek;
      await keepWebKeys([['K', key, 'kek']], null, sodium);
      state.kek = newKek;
      state.webKeyStoreKept = {};
      const before = await opens(null);
      const moved = await rewrapWebKeysOfOldKek(oldKek, sodium);
      const ids = [...records.keys()].filter(k => k.startsWith('key_store:'));
      return { before, moved, after: await opens(null), want: hex(key),
               underNew: ids.every(id => id.includes(webKeyStoreKekId(newKek, sodium))), count: ids.length };
    """)
    assert result["before"] is None
    assert result["moved"] == 1 and result["underNew"] and result["count"] == 1
    assert result["after"] == result["want"]
