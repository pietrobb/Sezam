"""The web key store's rules (plan WP8, R1; review C5, C7, C10): no new authority.

The kept keys of tests/test_r13_web_key_store.py add material, never power:
- each use is the shared core's held_key_use against the confirmed log; a
  key kept under one folder.key record (genesis, folder, author) is inert
  under a log that names the id with another author (a fork) - mutant WB5;
- the provenance is in the AEAD's associated data: a record whose binding is
  edited in IndexedDB opens nothing - mutant WB6;
- other bytes under a kept id are kept beside it quarantined, never used, and
  the record kept first does not change (review C7);
- a record under another KEK opens nothing until the old KEK seals it again;
- review 1 of WP8 (B4): an own key (source kek) is never bound to a record
  another account signed (review C5a) - mutant WB12; two records that would
  both open open none (fail closed) - mutant WB13; a kept key the log names
  but lets this account not hold, or any key a log names that is not the
  confirmed one, never goes into the key ring: not at a pull
  (takeKeptWebKeys) - mutant WB10, not at a set-aside restore
  (adoptWebKeysFromStore) - mutant WB11.
"""

from __future__ import annotations

from tests.test_review_web import _run, pytestmark  # noqa: F401
from tests.test_web_old_kek_records import FAKE_IDB

FUNCTIONS = [
    "syncCoreTeam", "idbKeysRequest", "listSetAsideRecords", "keepWebKeys", "webKeysFromStore",
    "rewrapWebKeysOfOldKek", "webKeyStoreKekId", "takeKeptWebKeys", "adoptWebKeysFromStore",
    "offerWebKeysOfOldKek", "forgetWebKeysOfOldKek",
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


def test_an_own_key_is_not_bound_to_a_record_another_account_signed():
    """Review C5a: a key this account's KEK opened ('kek') is bound only to a
    folder.key record this account signed; under another author's record it
    is kept unbound, and the core then keeps it inert under that log."""
    result = _go("""
      await keepWebKeys([['K', key, 'kek']], log('B'), sodium);
      const [row] = [...records.values()].filter(r => r.id.startsWith('key_store:'));
      return { author: row.author, genesis: row.genesis, open: await opens(log('B')),
               own: await opens(log('ME')) };
    """)
    assert result["author"] is None and result["genesis"] is None, result
    assert result["open"] is None, "an own key opened as the key another author's record names"
    # The same unbound own key under a record this account signed opens (the control).
    assert result["own"] is not None


def test_two_records_that_would_both_open_open_none():
    """Fail closed: two held records for one key id (one edited in beside the
    other) open nothing."""
    result = _go("""
      await keepWebKeys([['K', key, 'envelope']], log('A'), sodium);
      const fields = { user_id: 'ME', dek_id: 'K', source: 'envelope', genesis: 'G', folder: 'F', author: 'A',
                       state: 'held', why: null, conflict: '#beside' };
      const twin = sealWebKeyStoreRecord(fields, other, state.kek, sodium);
      records.set(twin.id, twin);
      return { open: await opens(log('A')) };
    """)
    assert result == {"open": None}


def test_a_kept_key_the_log_refuses_never_goes_into_the_key_ring():
    """A pull's kept keys (takeKeptWebKeys): one the log refuses (it names it
    but lets this account not hold it, or the log is not the confirmed one,
    when an unbound record opens with no log) goes apart only if the core
    lets it open as a replaced key, never into the key ring."""
    result = _go("""
      const run = (refused, supersededOk) => {
        const deks = {}, superseded = {};
        const raw = new Uint8Array(key);
        takeKeptWebKeys({ K: raw }, new Set(refused), () => supersededOk, deks, superseded, sodium);
        return { ring: !!deks.K, apart: !!superseded.K, wiped: raw.every(b => b === 0) };
      };
      const ring = {};
      const served = new Uint8Array(other);
      const fromStore = new Uint8Array(key);
      ring.K = served;
      takeKeptWebKeys({ K: fromStore }, new Set(), () => false, ring, {}, sodium);
      return { allowed: run([], false), refused: run(['K'], false), replaced: run(['K'], true),
               servedWins: hex(ring.K) === hex(other) && fromStore.every(b => b === 0) };
    """)
    assert result["allowed"] == {"ring": True, "apart": False, "wiped": False}
    assert result["refused"] == {"ring": False, "apart": False, "wiped": True}, "a refused kept key opened"
    assert result["replaced"] == {"ring": False, "apart": True, "wiped": False}
    assert result["servedWins"]


def test_a_restore_adopts_no_kept_key_a_log_that_is_not_the_confirmed_one_names():
    """adoptWebKeysFromStore (a set-aside restore): with a log the page does
    not trust, an unbound kept key (kept while the page had no log) opens
    under no log, but the log names it: it stays out of the key ring, as the
    server's own copies of it do. A key the log does not name is adopted."""
    result = _go("""
      await keepWebKeys([['K', key, 'envelope'], ['P', other, 'kek']], null, sodium);
      globalThis.webTeamLogTrusted = () => false;
      state.teamLog = { team: log('A'), records: [{}] };
      state.teamLogRefusal = null;
      state.deks = {}; state.supersededDeks = {};
      await adoptWebKeysFromStore(sodium);
      return { ring: Object.keys(state.deks).sort(), apart: Object.keys(state.supersededDeks) };
    """)
    assert result == {"ring": ["P"], "apart": []}, result


def test_the_pull_passes_its_refused_team_keys_to_the_kept_key_rule():
    """Review 2 of WP8 (mutant WB23): the pull hands takeKeptWebKeys the same
    set of refused team keys it strips from the server's copies (every key a
    log names that is not the confirmed one, or that the log lets this
    account not hold), so a kept key under such a log never enters the key
    ring there either (review 1 B4 C at its real place; the helper's own rule
    is test_a_kept_key_the_log_refuses_never_goes_into_the_key_ring)."""
    from tests.test_review_web import _function

    pull = _function("pullAndBuildTreeLocked")
    refused = pull.index("const refusedTeamKeys = new Set(")
    strip = pull.index("for (const id of refusedTeamKeys) {\n        delete candidateDeks[id];", refused)
    take = pull.index("takeKeptWebKeys(fromStore, refusedTeamKeys, supersededOk, candidateDeks, "
                      "candidateSuperseded, _sodium);")
    assert refused < strip < take
    assert pull.count("takeKeptWebKeys(") == 1
    # Nothing between the rule and the stripping widens or empties the set.
    between = pull[refused:take]
    assert "refusedTeamKeys = " not in between.replace("const refusedTeamKeys = new Set(", "", 1)
    assert "refusedTeamKeys.delete(" not in between and "refusedTeamKeys.clear(" not in between


def test_an_old_password_dialog_answered_by_another_session_declines_nothing():
    """Review 2 of WP8 (mutant WB21): the sign-in's old-password dialog is
    answered (null) because the session ended while it was open (a lock); by
    then another sign-in may hold the page's state. The answer is not a
    decline: no kept key is dropped. (Through the page, a lock also clears
    the account from the state, so test_a_lock_while_the_old_password_is_asked_declines_nothing
    cannot tell the guard from that; here the next session holds the state.)"""
    result = _go("""
      state.kek = oldKek;
      await keepWebKeys([['K', key, 'kek']], null, sodium);
      state.kek = newKek;
      state.username = 'me'; state.sessionSerial = 1;
      records.set('kdf_states:ME', { id: 'kdf_states:ME', states: 'aa' });
      parsePreAnchor = () => [{ check: new Uint8Array(32).fill(1), salt: new Uint8Array(16), time_cost: 3,
                                memory_cost: 65536, parallelism: 1 }];
      preAnchorCheck = () => new Uint8Array(32).fill(2);
      loadKekRotationJournal = async () => null;
      const call = globalThis.SezamSyncCore.call;
      globalThis.SezamSyncCore = { ...globalThis.SezamSyncCore,
        call: (op, args) => op === 'account_kdf_refusal' ? null : call(op, args) };
      globalThis.t = k => k;
      let asked = 0;
      askWebPassword = async () => { asked += 1; state.sessionSerial = 2; return null; };
      const offered = await offerWebKeysOfOldKek(sodium);
      return { asked, offered, kept: [...records.keys()].filter(k => k.startsWith('key_store:')).length };
    """)
    assert result == {"asked": 1, "offered": 0, "kept": 1}, result


DEAD = SETUP + """
  state.username = 'me';
  state.kek = oldKek;
  await keepWebKeys([['K', key, 'kek']], null, sodium);
  const [original] = [...records.keys()].filter(k => k.startsWith('key_store:'));
  const thirdKek = sodium.randombytes_buf(32);
  const id = k => webKeyStoreKekId(k, sodium);
  const journal = to => ({ username: 'me', user_id: 'ME', argon2_salt: 'AA11', key_store_from: id(oldKek),
                           key_store_to: id(to), key_store_copied: [original], key_store_put: [] });
  const saveJournal = async j => records.set('pending_kek_rotation:me', { id: 'pending_kek_rotation:me', journal: j });
  kekRotationRecordId = name => `pending_kek_rotation:${name}`;
  const others = async () => (await webKeyStoreOtherRecords(sodium)).map(r => r.id);
"""


def test_the_originals_a_journal_sealed_again_are_hidden_only_under_its_new_kek():
    """Review B3-1 of WP8 (B1, mutant WB26): while a journal of the page's
    password change is pending, the originals it sealed again are not another
    KEK's only while the session is under the journal's new KEK (the settle's
    case: their copy is the current one). Under any other KEK (the password
    changed elsewhere since) they are, for the old-password question."""
    result = _run(FUNCTIONS + ["webKeyStoreOtherRecords", "loadKekRotationJournal"],
                  f"(async () => {{ {DEAD}\n" + """
      state.kek = newKek;
      await saveJournal(journal(newKek));
      const underTo = await others();
      state.kek = thirdKek;
      await saveJournal(journal(newKek));
      const elsewhere = await others();
      return { underTo, elsewhere, original };
    })()""")
    assert result["underTo"] == [], "the originals of the change the session is under were offered"
    assert result["elsewhere"] == [result["original"]], "a pending journal hid the originals under another KEK"


def test_only_a_journal_no_sign_in_can_finish_is_dropped_and_only_it():
    """Review B3-1 of WP8 (B1): dropDeadKekRotationJournal clears a journal
    whose old and new KEK both differ from the sign-in's and whose salt is not
    the server's; it keeps one the sign-in is under (its old KEK: the change
    may still be resumed; its new KEK) or whose salt the server serves (the
    settle's), and one written before the key store. It deletes no kept key.
    Mutants WB28 (the old KEK's sign-in drops it), WB29 (the server's salt
    not checked)."""
    result = _run(FUNCTIONS + ["dropDeadKekRotationJournal", "loadKekRotationJournal",
                               "clearKekRotationJournal"], f"(async () => {{ {DEAD}\n" + """
      const meta = { argon2_salt: 'BB22' };
      const run = async (kek, j, m = meta) => {
        state.kek = kek;
        await saveJournal(j);
        const dropped = await dropDeadKekRotationJournal('me', m, sodium);
        return { dropped, stays: records.has('pending_kek_rotation:me') };
      };
      const legacy = journal(newKek);
      delete legacy.key_store_from; delete legacy.key_store_to;
      return {
        underFrom: await run(oldKek, journal(newKek)),
        underTo: await run(newKek, journal(newKek)),
        servedSalt: await run(thirdKek, journal(newKek), { argon2_salt: 'aa11' }),
        legacy: await run(thirdKek, legacy),
        dead: await run(thirdKek, journal(newKek)),
        kept: [...records.keys()].filter(k => k.startsWith('key_store:')),
        original,
      };
    })()""")
    keeps = {"dropped": False, "stays": True}
    assert result["underFrom"] == keeps, "a change the old password's sign-in may still resume was dropped"
    assert result["underTo"] == keeps and result["servedSalt"] == keeps and result["legacy"] == keeps, result
    assert result["dead"] == {"dropped": True, "stays": False}, "a journal no sign-in can finish stays"
    assert result["kept"] == [result["original"]], "dropping the journal deleted a kept key"
