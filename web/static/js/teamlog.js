// Signed team log: the web page's door to the Rust core (docs/DESIGN_TEAM_LOG.md).
// The replay and every decision from it live once in core/src/teamlog
// (docs/CORE_UNIFICATION.md), built for the page as vendor/sezam-sync-core.js;
// the desktop, the server and the phone ask the same core. This file only
// checks the signatures the core names (libsodium), signs new records and
// gives the replayed state to the code that reads it. The core must be ready
// (await SezamSyncCore.ready) before any of it is asked.
'use strict';

const SezamTeamLog = (() => {
  const FORMAT_VERSION = 2;
  const ZERO_HASH = '0'.repeat(64);

  class TeamLogError extends Error {
    constructor(code, seq, detail = '') {
      super(`team log record ${seq}: ${code}${detail ? ` (${detail})` : ''}`);
      this.name = 'TeamLogError';
      this.code = code;
      this.seq = seq;
    }
  }

  const call = (op, args) => globalThis.SezamSyncCore.call(op, args);

  function answer(out, name) {
    if (out.refused) throw new TeamLogError(out.refused.code, out.refused.seq, out.refused.detail);
    return out[name];
  }

  const fromHex = (hex) => Uint8Array.from(hex.match(/../g) || [], (b) => parseInt(b, 16));
  const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  const setOf = (names) => Object.fromEntries(names.map((name) => [name, true]));
  const mapValues = (obj, fn) => Object.fromEntries(Object.entries(obj).map(([k, v]) => [k, fn(v)]));

  // ── State: the core's, read by the code around it (never changed) ───
  const CORE = Symbol('core state');
  const HANDLE = Symbol('loaded in the core');
  const loaded = typeof FinalizationRegistry === 'function'
    ? new FinalizationRegistry((handle) => { try { call('team_log_free', { handle }); } catch { /* page gone */ } })
    : null;

  function fromCore(core) {
    const state = {
      org: core.org, genesisHash: core.genesis_hash, headSeq: core.head_seq, headHash: core.head_hash,
      members: mapValues(core.members, (m) => ({
        signingPk: m.signing_pk, encryptionPk: m.encryption_pk, role: m.role, active: m.active,
      })),
      folders: mapValues(core.folders, (gens) => gens.map((g) => [g.dek_id, g.author])),
      access: mapValues(core.access, (a) => ({ ...a })),
      stale: mapValues(core.stale, setOf),
      seenKeys: { ...core.seen_keys },
      dekIndex: mapValues(core.dek_index, (where) => [...where]),
      formerAdmins: mapValues(core.former_admins, setOf),
      formerWriters: mapValues(core.former_writers, setOf),
      rules: core.rules,
      orgRecovery: { ...core.org_recovery },
      orgRecoveryWrap: mapValues(core.org_recovery_wrap, (w) => ({ ...w })),
    };
    Object.defineProperty(state, CORE, { value: core });
    return state;
  }

  function toCore(state) {
    if (state[CORE]) return state[CORE];
    const keys = (set) => Object.keys(set).sort();
    return {
      org: state.org, genesis_hash: state.genesisHash, head_seq: state.headSeq, head_hash: state.headHash,
      members: mapValues(state.members, (m) => ({
        signing_pk: m.signingPk, encryption_pk: m.encryptionPk, role: m.role, active: !!m.active,
      })),
      folders: mapValues(state.folders, (gens) => gens.map(([dekId, author]) => ({ dek_id: dekId, author }))),
      access: mapValues(state.access, (a) => ({ ...a })),
      stale: mapValues(state.stale, keys),
      seen_keys: { ...state.seenKeys },
      dek_index: mapValues(state.dekIndex, (where) => [...where]),
      former_admins: mapValues(state.formerAdmins || {}, keys),
      former_writers: mapValues(state.formerWriters || {}, keys),
      rules: state.rules || 0,
      org_recovery: { ...(state.orgRecovery || {}) },
      org_recovery_wrap: mapValues(state.orgRecoveryWrap || {}, (w) => ({ ...w })),
    };
  }

  // Review 8bc70f7 M8: a state the core gave is loaded there once, not sent
  // whole with every question.
  // The state as the core's other operations take it: `team_handle` or `team`.
  function teamArgument(state) {
    if (!state[CORE]) return { team: toCore(state) };
    if (state[HANDLE] === undefined) {
      Object.defineProperty(state, HANDLE, { value: call('team_log_load', { state: state[CORE] }) });
      if (loaded) loaded.register(state, state[HANDLE]);
    }
    return { team_handle: state[HANDLE] };
  }

  function ask(state, fn, ...args) {
    const team = teamArgument(state);
    const questions = [{ fn, args }];
    if (team.team) return call('team_log_ask', { state: team.team, questions })[0];
    return call('team_log_ask', { handle: team.team_handle, questions })[0];
  }

  const emptyState = () => fromCore(call('team_log_empty_state', {}));

  // ── Records ─────────────────────────────────────────────────────────
  function canonical(value, seq = null) {
    try {
      return answer(call('team_log_canonical', { value }), 'text');
    } catch (err) {
      if (err instanceof TeamLogError) throw new TeamLogError(err.code, seq);
      throw err;
    }
  }

  function parseBody(body, seq) {
    if (typeof body !== 'string') throw new TeamLogError('bad_encoding', seq, 'body is not a string');
    try {
      return answer(call('team_log_parse_body', { body }), 'body');
    } catch (err) {
      if (err instanceof TeamLogError) throw new TeamLogError(err.code, seq);
      throw err;
    }
  }

  const recordHash = (record) => call('team_log_record_hash', { body: record.body, sig: record.sig });

  const newKeyMessage = (prev, userId, signingPk, encryptionPk) => fromHex(call('team_log_new_key_message', {
    prev, user_id: userId, signing_pk: signingPk, encryption_pk: encryptionPk,
  }));

  function signRecord(body, signingSk, sodium) {
    const text = canonical(body, body.seq ?? null);
    const message = fromHex(call('team_log_sig_message', { body: text }));
    return { body: text, sig: toHex(sodium.crypto_sign_detached(message, signingSk)) };
  }

  const stateToJson = (state) => ask(state, 'state_json');

  // ── Replay ──────────────────────────────────────────────────────────
  // How many of the core's signature checks pass, from the first.
  function passed(checks, sodium) {
    for (let i = 0; i < checks.length; i++) {
      let ok = false;
      try {
        ok = sodium.crypto_sign_verify_detached(fromHex(checks[i].sig), fromHex(checks[i].message), fromHex(checks[i].pk));
      } catch {
        ok = false;
      }
      if (!ok) return i;
    }
    return checks.length;
  }

  // Replay records onto state (a fresh log when null); the whole call fails
  // on the first bad record, state is never changed.
  function replay(records, sodium, state = null) {
    const base = state ? toCore(state) : null;
    const { checks } = call('team_log_replay', { records, state: base });
    return fromCore(answer(call('team_log_replay', { records, state: base, verified: passed(checks, sodium) }), 'state'));
  }

  const applyRecord = (state, record, sodium) => replay([record], sodium, state);

  const nextBody = (state, kind, author, data) => ask(state, 'next_body', kind, author, data);

  // ── Decisions (design §4.3), all the core's. Unknown is always "no". ─
  const isTeamFolder = (state, folder) => ask(state, 'is_team_folder', folder);
  const currentKey = (state, folder) => ask(state, 'current_key', folder);
  const keyGeneration = (state, folder, dekId) => ask(state, 'key_generation', folder, dekId);
  const isStale = (state, folder) => ask(state, 'is_stale', folder);
  const maySeal = (state, folder) => ask(state, 'may_seal', folder);
  const isAdmin = (state, userId) => ask(state, 'is_admin', userId);
  const mayWrite = (state, folder, userId) => ask(state, 'may_write', folder, userId);
  const keyRecipients = (state, folder) => ask(state, 'key_recipients', folder);
  const mayHoldKey = (state, userId, dekId) => ask(state, 'may_hold_key', userId, dekId);
  const envelopeValid = (state, signerId, targetId, dekId, level, targetEncryptionPk) =>
    ask(state, 'envelope_valid', signerId, targetId, dekId, level, targetEncryptionPk);
  // Why a live folder/item by userId sealed with dekId is not valid, or null
  // (the server's push rule; sealing=false for a pulled copy).
  const itemRefusal = (state, userId, objId, folder, dekId, ownDek, sealing = true) =>
    ask(state, 'item_refusal', userId, objId, folder, dekId, !!ownDek, !!sealing);
  const adminPolicyRefusal = (state) => ask(state, 'admin_policy_refusal');
  // Capability run 294: the log rotated userId away from signing key pkHex.
  const signingKeyRetired = (state, userId, pkHex) => !!state && ask(state, 'signing_key_retired', userId, pkHex);
  // sealing=false: a pulled deletion or move; heldSigner/heldDekId: the copy
  // a pulled move left (no removal when it is no part of that folder any more).
  const tombstoneRefusal = (state, userId, storedDekId, sealing = true) =>
    ask(state, 'tombstone_refusal', userId, storedDekId, !!sealing);
  const moveRefusal = (state, userId, oldFolder, newFolder, ownPersonal = false, sealing = true,
    heldSigner = null, heldDekId = null) =>
    ask(state, 'move_refusal', userId, oldFolder, newFolder, !!ownPersonal, !!sealing,
      ...(heldSigner == null ? [] : [heldSigner, heldDekId]));

  // ── Forks and restores ──────────────────────────────────────────────
  const readmitted = (bodies, index) => call('team_log_readmitted', { bodies, index });
  const restorePartEnd = (bodies, start, limit) => call('team_log_restore_part_end', { bodies, start, limit });
  const changeKey = (body) => answer(call('team_log_change_key', { body: canonical(body) }), 'key');

  // Review 18c300f R16-H1 (tests/vectors/team_log_fork.json): whether a device
  // follows a server log that forks from its copy. heldKeys: [signingPk,
  // encryptionPk] or null; withdrawn: a Set of record hashes; givenUp: a Set
  // of hashes of other accounts' lost records the user confirmed were given
  // up (review 1 of d14-tl, the desktop's 'sezam team-log follow-server').
  const forkRefusal = (lost, theirs, userId, heldKeys, withdrawn, givenUp = new Set()) => answer(call('team_log_fork', {
    lost, theirs, user_id: userId, held_keys: heldKeys, withdrawn: [...withdrawn].sort(), given_up: [...givenUp].sort(),
  }), 'fork');

  // The hashes of this account's lost records a device withdraws when it
  // follows a fork (capability finding 505).
  const forkAbandoned = (lost, userId) => answer(call('team_log_abandoned', { lost, user_id: userId }), 'hashes');

  // U7d (core/src/teamlog/fork_follow.rs, tests/vectors/team_log_fork_follow.json):
  // where a server log forks from this copy and whether it is followed
  // ({stand}, {refusal} or {fork, missing, relink}); then, on the served
  // records replayed, {stand} or {follow: {remake, link, abandoned}}.
  const forkFollows = (cause) => call('team_log_fork_follows', { cause });
  // givenUp (review 2 of d14-tl): as forkRefusal's, what the user gave up
  // with "Follow the server's team log".
  const forkSplit = (local, served, pins, userId, heldKeys, withdrawn, givenUp = new Set()) => call('team_log_fork_split', {
    local, served, pins, user_id: userId, held_keys: heldKeys, withdrawn: [...withdrawn].sort(),
    given_up: [...givenUp].sort(),
  });
  const forkTake = (state, head, lost, missing, userId, heldKeys, oldSigningPk) => call('team_log_fork_take', {
    state: toCore(state), head, lost, missing, user_id: userId, held_keys: heldKeys, old_signing_pk: oldSigningPk,
  });

  // R13 lost grant (A; the desktop's unnamed_removal.moot and
  // _drop_access_removed_since): what the removals `served` made past the
  // fork leave moot of `local`. {moot: hashes of the lost records
  // that only gave a removed member something, for forkSplit's givenUp (their
  // author does not make them again); remakes: of the changes to make again,
  // those that give a removed member nothing back}. With a hand-over to that
  // member goes its other half, its author's own step down.
  function forkRemovals(local, served, userId, sodium) {
    const hashed = (records) => records.map((r) => [recordHash(r, sodium), parseBody(r.body, null)]);
    const [mine, theirs] = [hashed(local), hashed(served)];
    const ours = new Set(mine.map(([hash]) => hash));
    const both = new Set(theirs.map(([hash]) => hash).filter((hash) => ours.has(hash)));
    const lost = mine.filter(([hash]) => !both.has(hash));
    const known = new Set(lost.map(([, body]) => changeKey(body)));
    const out = new Set();    // removed there, maybe let in again since
    const fresh = new Set();  // by a removal this copy did not lose, or of a member that log did not name
    theirs.forEach(([hash, body], i) => {
      // R13 lost grant D (the desktop's first_half): right before the fork, it
      // is the first half of the lost readmit too (the same bytes).
      const add = lost[0]?.[1];
      const firstHalf = i === both.size - 1 && add?.type === 'member.add' && add.data.user_id === body.data.user_id;
      if ((both.has(hash) && !firstHalf) || body.type !== 'member.remove') return;
      // The pair's member.add may be the lost one itself, right before the fork (the same bytes).
      const before = theirs[i - 1]?.[1];
      const unnamed = before?.type === 'member.add' && before.data.user_id === body.data.user_id &&
        before.author === body.author;
      out.add(body.data.user_id);
      if (unnamed || !known.has(changeKey(body))) fresh.add(body.data.user_id);
    });
    // Review 1 of int10-b, B1: a removal this copy lost and that log holds is
    // not made again; what it took (given before it, by seq) is not either.
    const removedAt = {};
    for (const [, { type, data, seq }] of lost) {
      if (type === 'member.remove' && out.has(data.user_id)) removedAt[data.user_id] = seq;
    }
    const given = ['member.add', 'member.role', 'member.keys', 'access.set'];
    let handedBy = null;
    const moot = new Set(lost.filter(([, { author, type, data }]) => {
      const gave = given.includes(type) && out.has(data.user_id);
      const stepDown = type === 'member.role' && data.user_id === author && author === handedBy;
      handedBy = gave && data.role === 'admin' ? author : null;
      return gave || stepDown;
    }).map(([hash]) => hash));
    const remakes = (bodies) => {
      let handed = false;  // a hand-over to a removed member goes whole
      return bodies.filter(({ type, data, seq }) => {
        const taken = (fresh.has(data.user_id) || seq < removedAt[data.user_id]) && ['member.add', 'member.role', 'access.set'].includes(type);
        if (taken && data.role === 'admin') handed = true;
        return !taken && !(handed && type === 'member.role' && data.user_id === userId && data.role !== 'admin');
      });
    };
    return { moot, remakes };
  }

  // R13 lost grant D (the desktop's unnamed_removal.without_half_readmits):
  // `local` without the lost readmits `served` holds one half of, and without
  // what else was lost about that member before them. Both changes were made
  // anew there, and they decide; the core takes a readmit whole or not at all.
  const HALF_READMIT = 'it holds one half of the readmit';  // core/src/teamlog/fork.rs
  function withoutHalfReadmits(local, served, sodium) {
    const hashes = (records) => new Set(records.map((r) => recordHash(r, sodium)));
    const [mine, theirs] = [hashes(local), hashes(served)];
    const bodyOf = (r) => parseBody(r.body, null);
    const made = new Set(served.filter((r) => !mine.has(recordHash(r, sodium))).map((r) => changeKey(bodyOf(r))));
    const lost = local.filter((r) => !theirs.has(recordHash(r, sodium)));
    const bodies = lost.map(bodyOf);
    const at = bodies.findIndex((first, i) => {
      const second = bodies[i + 1];
      return first.type === 'member.remove' && second?.type === 'member.add' &&
        first.data.user_id === second.data.user_id && made.has(changeKey(first)) !== made.has(changeKey(second));
    });
    if (at < 0) return local;
    const out = new Set(lost.slice(0, at + 2).filter((r, i) => bodies[i].data.user_id === bodies[at].data.user_id));
    return withoutHalfReadmits(local.filter((r) => !out.has(r)), served, sodium);
  }

  // I20 (the desktop's team_log_fork.passed_rotations, which says why): a fork
  // whose two sides took different identity rotations. `mine` and `there` are
  // the two logs replayed; the arguments of forkSplit, {moot, served, held,
  // withdrawn}.
  function passedRotations(local, served, mine, there, userId, held, withdrawn, sodium) {
    const keys = (team, id) => (team.members[id] ? `${team.members[id].signingPk} ${team.members[id].encryptionPk}` : '');
    const pastTheFork = (records, others) => {
      const known = new Set(others.map((r) => recordHash(r, sodium)));
      return records.map((r) => [recordHash(r, sodium), r]).filter(([hash]) => !known.has(hash))
        .map(([hash, r]) => [hash, parseBody(r.body, null)]);
    };
    const way = (records, id) => new Map(records.filter(([, body]) => body.type === 'member.keys' && body.author === id)
      .map(([hash, body]) => [hash, `${body.data.signing_pk} ${body.data.encryption_pk}`]));
    const [lost, made] = [pastTheFork(local, served), pastTheFork(served, local)];
    const end = keys(there, userId);
    const named = !!end && end === keys(mine, userId);
    const known = !!end && [keys(mine, userId), held?.join(' '), ...way(lost, userId).values()].includes(end);
    const own = known ? [...way(made, userId).keys()] : [];
    const moot = new Set();
    for (const id of Object.keys(there.members)) {
      const steps = [...way(lost, id).keys()];
      const goneThrough = [keys(there, id), ...way(made, id).values()].includes(keys(mine, id));
      steps.slice(0, goneThrough ? undefined : id === userId ? -1 : 0).forEach((hash) => moot.add(hash));
    }
    const again = named || made.every(([hash, body]) => body.author !== userId || withdrawn.has(hash));
    const passed = new Set(own.slice(0, -1));
    return {
      moot,
      served: served.filter((r) => !passed.has(recordHash(r, sodium))),
      held: named && own.length ? end.split(' ') : held,
      withdrawn: new Set([...withdrawn].filter((hash) => !(again && own.includes(hash)))),
    };
  }

  // U7e (core/src/teamlog/rotated.rs, tests/vectors/rotated_seals.json): the
  // team keys sealed again to members who rotated their identity since seq
  // `done`, {seal: [{folder, dek_id, user_id, encryption_pk, level}], advance}.
  const rotatedSeals = (state, done, bodies, userId, trusted, blocked, withheld, projected) =>
    call('team_log_rotated_seals', {
      state: toCore(state), done, bodies, user_id: userId, trusted, blocked,
      withheld: [...withheld].sort(), projected: projected ? toCore(projected) : null,
    });

  // The keys a removal gives an account the log never named (R13 lost grant
  // A; sezam.teamlog.removal_keys): hashes of its id, keys nobody holds.
  const removalKeys = (userId) => Object.fromEntries(['signing_pk', 'encryption_pk'].map((name) => [
    name, recordHash({ body: `sezam-unnamed-removal ${name} ${userId}`, sig: '' })]));

  // The data a lost change is made again with on `state`, or null when the log
  // has it already; TeamLogError when it can never land (the core's,
  // docs/CORE_UNIFICATION.md U7a).
  function resolveChange(state, kind, data) {
    if (kind === 'member.add' && state.members[data.user_id]?.active &&
        data.signing_pk === removalKeys(data.user_id).signing_pk) return null;  // the log names them now: only the removal is left
    return answer(ask(state, 'resolve_change', kind, data), 'data');
  }

  return {
    FORMAT_VERSION, ZERO_HASH, TeamLogError, canonical, parseBody, recordHash, newKeyMessage, signRecord,
    emptyState, stateToJson, applyRecord, replay, nextBody, teamArgument,
    isTeamFolder, currentKey, keyGeneration, isStale, maySeal, isAdmin, mayWrite, keyRecipients,
    mayHoldKey, envelopeValid, itemRefusal, tombstoneRefusal, moveRefusal, adminPolicyRefusal,
    signingKeyRetired, changeKey, readmitted, restorePartEnd, forkRefusal, forkAbandoned, forkFollows, forkSplit, forkTake, forkRemovals,
    HALF_READMIT, withoutHalfReadmits, passedRotations,
    resolveChange, removalKeys, rotatedSeals,
  };
})();

if (typeof globalThis !== 'undefined') globalThis.SezamTeamLog = SezamTeamLog;
