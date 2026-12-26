"""N4 on the web, the rules of the rebase over a re-key (the page's own functions, real crypto).

tests/test_r13_web_rebase_over_rekey.py runs the page against the real server;
here the server's copy is whatever a lying or honest server could serve, and
each guard of the rebase has its case:

* the same content under the folder's new key: rebased, one version above
  the server's copy, on its (version, hash), under the key the shared core
  names (never the replaced key the change was sealed under);
* another content (a real edit), the same content in another folder, a copy
  the page cannot open, no copy of the change's own base, or the folder's new
  key not here yet: the conflict stays, nothing is rebased;
* a pull keeps, as the conflict's base, only the copy of the change's own
  base (version and hash), never another copy it holds;
* only onto the newest copy the page has seen of the id (review 1 B1): a
  server that rolls the id back to an older copy, names a newer version, or
  serves two copies of one version gets the conflict;
* "the same content" is all of it: a rename, a tag or another meta key, a
  folder's new name each stay a conflict (review 1 B2);
* "Keep my changes" (the user's explicit choice) puts a chosen conflict's
  change on top of the server's version, whatever its content; a refusal of
  the team log (no server version) is not a version to build on;
* review 7 B1: both seal under the key a write into the folder takes now
  (a move into another key tree: that tree's key), the automatic rebase only
  over a copy under that key, and neither drops a conflict for a write the
  core's write rule refuses;
* review 8 B1: the automatic rebase seals only under the core's successor
  of the change's own key (a re-key), never another tree's (a move, honest
  or forged): a move is a conflict for Keep or "Use the server's version".
"""

from __future__ import annotations

import json
import subprocess

from tests.node_support import node_cmd
from tests.test_review_web import ROOT, VENDOR

APP_JS = ROOT / "web" / "static" / "js" / "app.js"

HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const { webcrypto } = require('crypto');
const context = {
  console, setTimeout, clearTimeout, setInterval, clearInterval,
  TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, DataView, Promise,
  WebAssembly, Blob, URL, crypto: webcrypto,
  location: { origin: 'https://sezam.invalid', search: '' },
  addEventListener() {},
  atob: (value) => Buffer.from(value, 'base64').toString('binary'),
  btoa: (value) => Buffer.from(value, 'binary').toString('base64'),
  document: { addEventListener() {} },
};
context.window = context;
context.self = context;
context.globalThis = context;
vm.createContext(context);
for (const path of process.argv.slice(1, 4)) vm.runInContext(fs.readFileSync(path, 'utf8'), context);
const page = code => vm.runInContext(code, context);
(async () => {
  await context.sodium.ready;
  vm.runInContext(fs.readFileSync(require('path').join(require('path').dirname(process.argv[1]),
    'sezam-sync-core.js'), 'utf8'), context);
  await context.SezamSyncCore.ready;
  const s = context.sodium;
  const key = n => context.Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + n) & 255);
  const OLD = '01JD00000000000000000000OL', NEW = '01JD00000000000000000000NW';
  const OTHER = '01JD00000000000000000000OT', LATER = '01JD00000000000000000000LT';
  const E = '01JE0000000000000000000001', F = '01JF0000000000000000000001';
  const keys = { [OLD]: key(1), [NEW]: key(2), [OTHER]: key(3) };
  const b64 = bytes => Buffer.from(bytes).toString('base64');
  const item = (version, dekId, password, extra = {}, meta = {}) => {
    const content = { name: 'vpn', tags: [], fields: [{ key: 'password', value: password, sensitive: true }], ...meta };
    const payload = b64(context.encryptEntryPayload(content, dekId, E, version, keys[dekId], s));
    const tag = Object.keys(meta).length ? `-${JSON.stringify(meta)}` : '';
    return { id: E, object_type: 'entry', version, payload, payload_hash: `h${version}-${dekId}-${password}${tag}`,
             parent_ref: F, is_deleted: 0, ...extra };
  };
  // A folder (node) G in F: its name is all its content.
  const G = '01JF0000000000000000000003';
  const folder = (version, dekId, name) => ({
    id: G, object_type: 'node', version, parent_ref: F, is_deleted: 0, payload_hash: `n${version}-${dekId}-${name}`,
    payload: b64(context.encryptEnvelope({ name }, page('BLOB_KIND').NODE_META, dekId, G, version, keys[dekId], s)),
  });
  // Stubs: what the rebase seals (signing needs no keypair here), saving,
  // rendering, and the core's input (the archive OLD -> NEW, both held).
  const sealed = [];
  context.sealVaultObject = async obj => {
    sealed.push({ id: obj.id, version: obj.version, key: obj.dekId, content: obj.payloadData, raw: obj.rawPayload });
    return { id: obj.id, object_type: obj.object_type, version: obj.version, parent_ref: obj.parent_ref,
             is_deleted: obj.is_deleted || 0, payload: 'resealed', payload_hash: `r${obj.version}` };
  };
  context.saveWebDirtyState = async () => {};
  context.renderWebSyncConflicts = () => {};
  let successors = { [OLD]: NEW };
  let trusted = false;
  context.resealContext = () => ({ trusted, successors, held: Object.keys(page('state').deks) });
  const base = item(2, OLD, 'v1');
  const local = { ...item(3, OLD, 'web-edit'), base_version: 2, base_payload_hash: base.payload_hash };
  // `seen` (the newest copy the page has seen of the id) is the server's
  // copy itself unless a case says otherwise; the copy the pull applied of it
  // (`held`) is the server's copy with the signer the pull verified, this
  // account's own (`signer`), in this account's own top-level folder F (no
  // team log: the core's authority rule accepts only this account's writes).
  const OWN = '01JU000000000000000000000W', BOB = '01JU000000000000000000000B';
  page('state').userId = OWN;
  page('state').teamLogRefusal = null;
  // The folder F as the page shows it (resolveWriteDekId walks it: no personal tree).
  page('state').nodes = { [F]: { id: F, name: 'Ops', parent_ref: null, version: 1, signer: OWN } };
  const top = { id: F, object_type: 'node', version: 1, parent_ref: null, is_deleted: 0, payload_hash: 'f1',
                payload: '', signer: OWN };
  async function rebase(server, { withBase = true, deks = { [NEW]: keys[NEW] }, seen = [server], held = undefined,
                                  mine = local, own = base, signer = OWN } = {}) {
    const state = page('state');
    const id = server.id;
    state.deks = deks;
    state.supersededDeks = { [OLD]: keys[OLD] };
    state.syncObjects = { [F]: top, ...(held === null ? {} : { [id]: held || { ...server, signer } }) };
    state.outbox = { [id]: mine };
    state.outboxSent = { [id]: [[3, mine.payload_hash]] };
    state.syncConflicts = { [id]: { local_object: mine, server_object: server, detected_at: 1,
                                    ...(withBase ? { base_object: own } : {}),
                                    ...(seen ? { seen: context.webNewestSeen(null, seen) } : {}) } };
    sealed.length = 0;
    const count = await context.rebaseWebConflictsOverUnchangedContent(s);
    const queued = state.outbox[id];
    return { count, conflict: Boolean(state.syncConflicts[id]), sealed: [...sealed],
             queued: { version: queued.version, base_version: queued.base_version ?? null,
                       base_payload_hash: queued.base_payload_hash ?? null } };
  }
  const out = {};
  out.rekeyed = await rebase(item(3, NEW, 'v1'));
  out.edited = await rebase(item(3, NEW, 'desk-edit'));
  out.unopened = await rebase(item(3, OTHER, 'v1'));
  out.moved = await rebase(item(3, NEW, 'v1', { parent_ref: '01JF0000000000000000000002' }));
  // Review 7 B1 masked the two guards above in this harness (a key a write
  // into F takes cannot be found here, so nothing is sealed either way):
  // the server copy names a key the page holds (NEW) but NEW does not open
  // it, and F's own key is found (nearestFolderDekId: NEW) for the move.
  out.unopened_held_key = await rebase({ ...item(3, NEW, 'v1'), payload_hash: 'h3-forged',
    payload: b64(context.encryptEntryPayload({ name: 'vpn', tags: [], fields: [{ key: 'password', value: 'v1',
      sensitive: true }] }, NEW, E, 3, key(9), s)) });
  {
    const nearest = context.nearestFolderDekId;
    context.nearestFolderDekId = folder => (folder === F ? NEW : nearest(folder));
    out.moved_key_found = await rebase(item(3, NEW, 'v1', { parent_ref: '01JF0000000000000000000002' }));
    context.nearestFolderDekId = nearest;
  }
  out.deleted = await rebase(item(3, NEW, 'v1', { is_deleted: 1 }));
  out.no_base = await rebase(item(3, NEW, 'v1'), { withBase: false });
  // Review 7 B1: the server's copy under a key that is no successor of the
  // change's own (a folder moved into another key tree sealed the item again
  // under that tree's key, OTHER): never rebased under the change's old key.
  // Review 8 B1: nor under the key a write into the folder takes now (the
  // copy's own, OTHER): the page stores a move even when its pull refused it
  // (a forged one), so the automatic rebase follows a re-key only; a move is
  // a conflict the user resolves (Keep, "Use the server's version").
  out.no_successor = await rebase(item(3, OTHER, 'v1'), { deks: { [NEW]: keys[NEW], [OTHER]: keys[OTHER] } });
  // ... and only for a write the core's write rule takes (the push's check):
  // one it refuses is never queued in the conflict's place.
  {
    const allows = context.assertTeamLogAllowsWrite;
    context.assertTeamLogAllowsWrite = () => {
      throw Object.assign(new Error("sealed with another folder's team key"), { teamLogRefused: true });
    };
    out.write_refused = await rebase(item(3, NEW, 'v1'));
    context.assertTeamLogAllowsWrite = allows;
  }
  // Review 6 (C8): a change made on a tombstone (a restore) is no change of
  // the content a re-key sealed again: its base is not compared, nothing rebased.
  out.tombstone_base = await rebase(item(3, NEW, 'v1'), { own: { ...base, is_deleted: 1 } });
  successors = { [OLD]: LATER };  // the folder's newest key is not here yet
  out.waits = await rebase(item(3, NEW, 'v1'));
  // Review 2 B3: a 'wait' is no key to seal under. The page still holds the
  // replaced key (no log retired it) and the server's newer copy is sealed
  // under it with the base's content; the folder's newest key is not here:
  // sealed under the replaced key, the change would go to the removed member.
  out.waits_old_key = await rebase(item(3, OLD, 'v1'), { deks: { [OLD]: keys[OLD] } });
  // ... and the key comes from the team log the page trusts (the core's
  // reseal_targets with the team), also where no archive proves it (another
  // admin's re-key, an archive the server does not serve). The writer's
  // authority under a log is the core's: the real-server tests pin both its
  // refusal (the forged copies) and its acceptance (a member's edit over the
  // admin's re-key, review 5 B1); the stub log here has none, so these cases
  // take every writer as accepted.
  const writesNotToSeal = context.writesNotToSeal;
  context.writesNotToSeal = () => new Set();
  successors = {};
  trusted = true;
  // A write into a team folder takes the log's current key (resolveWriteDekId:
  // nearestFolderDekId); the write rule is the core's (stubbed, as above).
  context.SezamTeamLog = { mayHoldKey: () => true, currentKey: (team, folder) => team.folders[folder].at(-1)[0] };
  const teamFolderAbove = context.webTeamFolderAbove;
  const allowsWrite = context.assertTeamLogAllowsWrite;
  context.webTeamFolderAbove = (objects, team, id) => (id && Object.hasOwn(team.folders, id) ? id : null);
  context.assertTeamLogAllowsWrite = () => {};
  const teamOf = (gens, folder = F) => ({ folders: { [folder]: gens.map(k => [k]) },
                                          dekIndex: Object.fromEntries(gens.map((k, i) => [k, [folder, i]])) });
  page('state').teamLog = { team: teamOf([OLD, NEW]) };
  out.team_rekeyed = await rebase(item(3, NEW, 'v1'));
  // ... the copy under the replaced key (this account's, no archive proves
  // the successor): the log names NEW for it too, rebased there.
  out.team_old_key_copy = await rebase(item(3, OLD, 'v1'));
  // Review 7 B1: a copy under a key that does not lead to the folder's current
  // key is no re-key: the automatic rebase needs the copy under that key.
  out.team_other_key = await rebase(item(3, OTHER, 'v1'), { deks: { [NEW]: keys[NEW], [OTHER]: keys[OTHER] } });
  page('state').teamLog = { team: teamOf([OLD, LATER]) };
  out.team_waits_old_key = await rebase(item(3, OLD, 'v1'), { deks: { [OLD]: keys[OLD] } });
  // Review 3 B3: a log the core does not trust (an unconfirmed or forged
  // genesis, a log the page refused) steers no successor. Here it names
  // LATER (not held) over the successor a signed archive proves (OLD -> NEW,
  // NEW held) for a key of another folder H: the copy under OLD is rebased
  // under NEW, as with no log at all.
  trusted = false;
  successors = { [OLD]: NEW };
  page('state').teamLog = { team: teamOf([OLD, LATER], '01JF0000000000000000000009') };
  out.untrusted_team = await rebase(item(3, OLD, 'v1'));
  // Review 7 B1: in a folder the log names (F), a write takes the log's
  // current key, as an edit made now does (and the push's rule refuses a
  // team write while the log is not trusted): LATER is not here, so the
  // conflict stays until it is; nothing is sealed under the log's key or OLD.
  page('state').teamLog = { team: teamOf([OLD, LATER]) };
  out.untrusted_team_folder = await rebase(item(3, NEW, 'v1'));
  page('state').teamLog = null;
  delete context.SezamTeamLog;
  context.webTeamFolderAbove = teamFolderAbove;
  context.assertTeamLogAllowsWrite = allowsWrite;
  context.writesNotToSeal = writesNotToSeal;
  trusted = false;
  successors = { [OLD]: NEW };
  // N4 review 4 B1: only on a copy whose writer the core's authority rule
  // accepts. The server serves the base's plaintext above a real edit signed
  // by another account (a read-only member, or the member just removed, under
  // the replaced key it still holds): no team log accepts it here.
  out.foreign_signer = await rebase(item(3, NEW, 'v1'), { signer: BOB });
  out.foreign_signer_old_key = await rebase(item(3, OLD, 'v1'), { signer: BOB });
  // (The same copies signed by this account are rebased: the signer decides.)
  out.own_signer_old_key = await rebase(item(3, OLD, 'v1'));
  // ... judged on the copy this pull applied (its verified signer): a held
  // copy that is another one (this account's own, another hash) judges
  // nothing of the server's copy, and no held copy cannot be judged.
  out.not_applied = await rebase(item(3, NEW, 'v1', { signer: BOB }),
    { held: { ...item(3, NEW, 'v1'), payload_hash: 'h3-own-other', signer: OWN } });
  out.nothing_applied = await rebase(item(3, NEW, 'v1'), { held: null });
  // ... and while the page refuses the team log, no writer is judged.
  page('state').teamLogRefusal = { teamLogCause: 'forked' };
  out.log_refused = await rebase(item(3, NEW, 'v1'));
  {
    // ... also in this account's personal tree (where a write still goes out
    // under a refused log, INV-7 rule 1, and the key is found): nothing is
    // built on while the log is refused.
    const nodes = page('state').nodes;
    const allows = context.assertTeamLogAllowsWrite;
    page('state').nodes = { [F]: { ...nodes[F], personal: true, dekId: NEW } };
    context.assertTeamLogAllowsWrite = () => {};
    context.webPersonalTree = () => ({ tree: [F] });
    out.log_refused_personal = await rebase(item(3, NEW, 'v1'));
    delete context.webPersonalTree;
    context.assertTeamLogAllowsWrite = allows;
    page('state').nodes = nodes;
  }
  page('state').teamLogRefusal = null;
  // Review 1 B2 (A1): "the same content" is all of it, not the fields alone:
  // another member's rename, tag or meta change is a real change.
  out.renamed = await rebase(item(3, NEW, 'v1', {}, { name: 'vpn-renamed' }));
  out.tagged = await rebase(item(3, NEW, 'v1', {}, { tags: ['prod'] }));
  out.meta = await rebase(item(3, NEW, 'v1', {}, { tier: 'high' }));
  // Review 2 B2: an owner's or admin's switch of 'shared' is a version with
  // the same plaintext; rebased over, the queued change put its own policy
  // back. A missing policy is 'owner_only' on both sides.
  out.policy_changed = await rebase(item(3, NEW, 'v1', { write_policy: 'owner_only' }),
    { own: { ...base, write_policy: 'shared' }, mine: { ...local, write_policy: 'shared' } });
  out.policy_opened = await rebase(item(3, NEW, 'v1', { write_policy: 'shared' }),
    { mine: { ...local, write_policy: 'shared' } });
  out.policy_default = await rebase(item(3, NEW, 'v1', { write_policy: 'owner_only' }));
  // ... and the content is every key of both envelopes: the phone's notes in
  // the data (decryptEntryPayload's merged view drops them) are content too.
  {
    const KIND = page('BLOB_KIND');
    const meta = context.encryptEnvelope({ name: 'vpn' }, KIND.ENTRY_META, NEW, E, 3, keys[NEW], s);
    const data = context.encryptEnvelope({ fields: [{ key: 'password', value: 'v1', sensitive: true }],
                                           notes: 'from the phone' }, KIND.ENTRY_DATA, NEW, E, 3, keys[NEW], s);
    const framed = new Uint8Array(4 + meta.length + data.length);
    new DataView(framed.buffer).setUint32(0, meta.length, false);
    framed.set(meta, 4);
    framed.set(data, 4 + meta.length);
    out.notes = await rebase({ ...item(3, NEW, 'v1'), payload: b64(framed), payload_hash: 'h3-notes' });
  }
  const folderBase = folder(2, OLD, 'Ops');
  const folderLocal = { ...folder(3, OLD, 'Ops-web'), base_version: 2, base_payload_hash: folderBase.payload_hash };
  out.folder_rekeyed = await rebase(folder(3, NEW, 'Ops'), { mine: folderLocal, own: folderBase });
  out.folder_renamed = await rebase(folder(3, NEW, 'Ops-desk'), { mine: folderLocal, own: folderBase });
  // Review 1 B1: only onto the newest copy the page has seen of the id.
  out.rolled_back = await rebase(item(3, NEW, 'v1'), { seen: [item(4, NEW, 'desk-edit'), item(3, NEW, 'v1')] });
  out.named_above = await rebase(item(3, NEW, 'v1'), { seen: [{ id: E, version: 4, payload_hash: 'x' }, item(3, NEW, 'v1')] });
  out.equivocated = await rebase(item(3, NEW, 'v1'), { seen: [item(3, NEW, 'desk-edit'), item(3, NEW, 'v1')] });
  // Review 4 B2: the page saw the re-key's copy X of v3 first (not rebased
  // then: the key wait), then another signed v3 Y (a real edit); the server
  // serves X again. Only `split` tells X is not the newest copy seen.
  out.equivocated_x_first = await rebase(item(3, NEW, 'v1'),
    { seen: [item(3, NEW, 'v1'), item(3, NEW, 'desk-edit')] });
  out.nothing_seen = await rebase(item(3, NEW, 'v1'), { seen: null });

  // The pull keeps as the conflict's base only the copy of the change's own base.
  const reconcile = (held, prior = {}) => {
    const server = item(4, NEW, 'v1');
    const r = context.reconcileWebDirtyState([server], { [E]: local }, prior, {}, held);
    return r.conflicts[E] ? (r.conflicts[E].base_object ? r.conflicts[E].base_object.version : 'none') : 'no conflict';
  };
  out.reconcile = {
    held_base: reconcile({ [E]: base }),
    held_other: reconcile({ [E]: item(3, OLD, 'desk-edit') }),
    held_other_prior_base: reconcile({ [E]: item(3, OLD, 'desk-edit') },
      { [E]: { local_object: local, server_object: item(3, OLD, 'desk-edit'), base_object: base } }),
    nothing_held: reconcile(null),
    // Review 1 B2 (A2): a copy of the base's version with another hash (an
    // equivocated base) is not the change's base.
    held_base_version_other_hash: reconcile({ [E]: item(2, OLD, 'desk-edit') }),
  };
  // ... and so nothing is rebased: the server's newer copy re-keyed that
  // other content, not what the change was made on.
  {
    const state = page('state');
    state.deks = { [NEW]: keys[NEW] };
    state.supersededDeks = { [OLD]: keys[OLD] };
    const server = item(3, NEW, 'desk-edit');
    state.syncObjects = { [F]: top, [E]: { ...server, signer: OWN } };
    state.outboxSent = {};
    const r = context.reconcileWebDirtyState([server], { [E]: local }, {}, {}, { [E]: item(2, OLD, 'desk-edit') });
    state.outbox = r.outbox;
    state.syncConflicts = r.conflicts;
    sealed.length = 0;
    out.equivocated_base = { count: await context.rebaseWebConflictsOverUnchangedContent(s),
                             conflict: Boolean(state.syncConflicts[E]), sealed: sealed.length };
  }
  // Review 1 B1: what a pull and a refused push leave as the newest copy seen.
  {
    const v4 = item(4, NEW, 'desk-edit');
    const v3 = item(3, NEW, 'v1');
    const first = context.reconcileWebDirtyState([v4], { [E]: local }, {}, {}, { [E]: base }).conflicts[E];
    // The server then serves the older re-key copy: the seen copy stays v4.
    const rolled = context.reconcileWebDirtyState([v3], { [E]: local }, { [E]: first }, {}, { [E]: v3 }).conflicts[E];
    const newer = context.reconcileWebDirtyState([item(5, NEW, 'v1')], { [E]: local }, { [E]: rolled }, {}, { [E]: v3 })
      .conflicts[E];
    // Review 6 (C4): the copy the page holds counts as seen too (a newer one
    // than the server serves now: the server rolled the id back).
    const heldNewer = context.reconcileWebDirtyState([v3], { [E]: local }, {}, {}, { [E]: v4 }).conflicts[E];
    // Review 6 B1: what an older page kept as seen (a lied version the server
    // cannot hold) is no floor once the conflict is met again.
    const poisoned = context.webNewestSeen({ version: 2 ** 40, copy: null, split: false }, [v3]);
    out.seen = {
      first: [first.seen.version, first.seen.copy.payload_hash, first.seen.split],
      rolled: [rolled.seen.version, rolled.seen.copy.payload_hash, rolled.seen.split],
      newer: [newer.seen.version, newer.seen.copy.payload_hash, newer.seen.split],
      held_newer: [heldNewer.seen.version, heldNewer.seen.copy.payload_hash, heldNewer.seen.split],
      poisoned: [poisoned.version, poisoned.copy.payload_hash, poisoned.split],
    };
  }
  // Keep my changes (the user's choice): on top of the server's version the
  // conflict names, whatever its content; a refusal (no server version) stays.
  context.retryAllWebDirtyObjects = async () => {};
  const keep = async (server, ids = [E], { seen = null, held = null, sent = [], deks = { [NEW]: keys[NEW] } } = {}) => {
    const state = page('state');
    state.deks = deks;
    state.supersededDeks = { [OLD]: keys[OLD] };
    state.syncObjects = held ? { [E]: held } : {};
    state.outbox = { [E]: local };
    state.outboxSent = { [E]: [[3, local.payload_hash], ...sent] };
    state.syncConflicts = { [E]: { local_object: local, server_object: server, detected_at: 1,
                                   ...(seen ? { seen: context.webNewestSeen(null, seen) } : {}) } };
    sealed.length = 0;
    await context.keepWebConflictedChanges(ids);
    const queued = state.outbox[E];
    return { conflict: Boolean(state.syncConflicts[E]), sealed: sealed.map(x => [x.key, x.version]),
             queued: [queued.version, queued.base_version ?? null, queued.base_payload_hash ?? null] };
  };
  const edited = item(3, NEW, 'desk-edit');
  out.keep = {
    edited: await keep(edited),
    named_only: await keep({ id: E, version: 3, payload_hash: edited.payload_hash }),
    refused: await keep({ id: E, version: null, payload_hash: null }),
    not_chosen: await keep(edited, []),
    // Review 1 B1: kept on a copy older than one the page has seen or holds,
    // the change goes one above those (it never signs a second copy of one).
    above_seen: await keep(edited, [E], { seen: [item(5, NEW, 'desk-edit-2'), edited] }),
    above_held: await keep(edited, [E], { held: item(6, NEW, 'desk-edit-3') }),
    // Review 6 (C3): ... and above every version this browser sent of it
    // (a push refused, its reply lost): never a second copy of a version it signed.
    above_sent: await keep(edited, [E], { sent: [[7, 'x7']] }),
    // Review 6 B1: a refusal's version is unsigned. Kept one above the top
    // version the server holds (2^31-1, its SyncObject bound), or on a version
    // it cannot hold, the change is refused (HTTP 422) on every Retry for
    // good and is no conflict any more: the conflict stays, nothing sealed.
    lied_top: await keep({ id: E, version: 2147483647, payload_hash: edited.payload_hash }),
    lied_above: await keep({ id: E, version: 2 ** 31 + 5, payload_hash: edited.payload_hash }),
    lied_negative: await keep({ id: E, version: -1, payload_hash: edited.payload_hash }),
    // ... and a base by version only (the reply named no hash, or one that is
    // no SHA-256 hex): the server refuses it (426) on every Retry.
    lied_no_hash: await keep({ id: E, version: 3, payload_hash: null }),
    // ... and a version the server cannot hold, named once, raises no floor.
    lied_seen: await keep(edited, [E], { seen: [{ id: E, version: 2 ** 40, payload_hash: 'x' }, edited] }),
    // Review 7 B1: the item moved into another key tree (the copy the page
    // holds, the server's, is under OTHER): Keep seals under the key a write
    // into the folder takes now, never the change's old key's target.
    moved_key: await keep(item(3, OTHER, 'desk-edit'), [E],
      { held: item(3, OTHER, 'desk-edit'), deks: { [NEW]: keys[NEW], [OTHER]: keys[OTHER] } }),
  };
  {
    // Review 8 note E1: Keep where the successor of the change's own key is
    // here (the archive OLD -> NEW) but the key the write rule names for the
    // folder (resolveWriteDekId, stubbed: LATER) is not. In the page that
    // rule throws for a team folder whose current key is not here and names
    // held keys elsewhere; the guard is Keep's last line before sealing:
    // nothing is sealed under a key the page does not hold, the conflict stays.
    const resolve = context.resolveWriteDekId;
    context.resolveWriteDekId = () => LATER;
    out.keep.write_key_not_held = await keep(edited);
    context.resolveWriteDekId = resolve;
  }
  {
    // Review 8: the automatic rebase seals only under `own` (so its key wait
    // is also `to`'s); the core's wait on the change's own key is Keep's.
    // The change's key OLD leads to LATER (not here yet) while the copy the
    // page holds is under NEW: Keep waits (nothing sealed under NEW, which
    // LATER's re-key replaced), the conflict stays.
    const before = successors;
    successors = { [OLD]: LATER };
    out.keep.waits = await keep(edited, [E], { held: item(3, NEW, 'desk-edit') });
    successors = before;
  }
  {
    // ... and Keep drops no conflict for a write the core's rule refuses.
    const allows = context.assertTeamLogAllowsWrite;
    context.assertTeamLogAllowsWrite = () => {
      throw Object.assign(new Error("sealed with another folder's team key"), { teamLogRefused: true });
    };
    out.keep.write_refused = await keep(edited);
    context.assertTeamLogAllowsWrite = allows;
  }
  // Review 2 B1: a write of this account held under a replaced key is sealed
  // again under the folder's successor with every key of its data (the
  // phone's notes), as the re-key now seals what it opened.
  {
    const state = page('state');
    const KIND = page('BLOB_KIND');
    state.deks = { [OLD]: keys[OLD], [NEW]: keys[NEW] };
    state.supersededDeks = {};
    state.syncObjects = { [OLD]: { id: OLD, object_type: 'dek', parent_ref: F, version: 1, is_deleted: 0 } };
    state.teamLog = null;
    const phoneData = { fields: [{ key: 'password', value: 'v1', sensitive: true }], notes: 'from the phone' };
    const metaEnv = context.encryptEnvelope({ name: 'vpn' }, KIND.ENTRY_META, OLD, E, 3, keys[OLD], s);
    const dataEnv = context.encryptEnvelope(phoneData, KIND.ENTRY_DATA, OLD, E, 3, keys[OLD], s);
    const framed = new Uint8Array(4 + metaEnv.length + dataEnv.length);
    new DataView(framed.buffer).setUint32(0, metaEnv.length, false);
    framed.set(metaEnv, 4);
    framed.set(dataEnv, 4 + metaEnv.length);
    sealed.length = 0;
    await context.resealUnderFolderSuccessor(
      { id: E, object_type: 'entry', version: 3, payload: b64(framed), parent_ref: F, is_deleted: 0 }, 4, {});
    const [again] = sealed;
    const raw = again.raw || new Uint8Array(4);  // (sealed from a merged view: no raw payload)
    const metaLen = new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getUint32(0, false);
    const opened = kind => again.raw ? context.decryptEnvelope(kind === KIND.ENTRY_META ? raw.slice(4, 4 + metaLen)
      : raw.slice(4 + metaLen), E, 4, { [NEW]: keys[NEW] }, s, kind) : again.content;
    out.successor_reseal = { key: again.key, version: again.version, meta: opened(KIND.ENTRY_META),
                             data: opened(KIND.ENTRY_DATA) };
  }
  process.stdout.write(JSON.stringify(out));
})().catch((error) => { console.error(error); process.exit(1); });
"""


def _outcome() -> dict:
    out = subprocess.run(
        [node_cmd(), "-e", HARNESS, str(VENDOR / "libsodium-sumo.min.js"),
         str(VENDOR / "libsodium-wrappers.min.js"), str(APP_JS)],
        capture_output=True, text=True, timeout=120,
    )
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_the_page_rebases_only_over_the_same_content():
    out = _outcome()
    # The re-key's copy: sealed again under the folder's current key (not the
    # replaced one the change was under), one above the server's v3, on it.
    assert out["rekeyed"]["count"] == 1 and not out["rekeyed"]["conflict"], out["rekeyed"]
    [sealed] = out["rekeyed"]["sealed"]
    assert sealed["key"] == "01JD00000000000000000000NW", sealed
    assert sealed["version"] == 4 and sealed["content"]["fields"][0]["value"] == "web-edit", sealed
    assert out["rekeyed"]["queued"] == {"version": 4, "base_version": 3,
                                        "base_payload_hash": "h3-01JD00000000000000000000NW-v1"}
    # Everything else stays the conflict it was: nothing sealed, the change as queued.
    stays = ("edited", "unopened", "moved", "deleted", "no_base", "waits", "renamed", "tagged", "meta",
             "rolled_back", "named_above", "equivocated", "nothing_seen", "policy_changed", "policy_opened", "notes", "waits_old_key",
             "team_waits_old_key", "equivocated_x_first", "foreign_signer", "foreign_signer_old_key", "not_applied",
             "nothing_applied", "log_refused", "tombstone_base", "team_other_key", "untrusted_team_folder",
             "no_successor",
             "unopened_held_key", "moved_key_found", "log_refused_personal")
    # Review 4 B1: the replaced key's copy with the base's content, signed by
    # this account, is rebased (so foreign_signer_old_key stays for its signer).
    assert out["own_signer_old_key"]["count"] == 1 and not out["own_signer_old_key"]["conflict"], out
    assert [x["key"] for x in out["own_signer_old_key"]["sealed"]] == ["01JD00000000000000000000NW"], out
    for case in stays:
        assert out[case]["count"] == 0 and out[case]["conflict"], (case, out[case])
        assert out[case]["sealed"] == [], (case, out[case])
        assert out[case]["queued"]["version"] == 3 and out[case]["queued"]["base_version"] == 2, (case, out[case])


def test_the_rebase_takes_the_key_a_write_into_the_folder_takes_now():
    """Review 7 B1: the rebase sealed the change under the target of its own
    key (as_is), not the folder's current key. A folder moved into another
    key tree seals its items again, the same content, under that tree's key,
    which is no successor of the old one: rebased under the old tree's key,
    the write was refused by the core's rule on every Retry with no conflict
    left (INV-7), and with no team log it went to the old tree's members.
    Now the key is the one a write into the folder takes now (resolveWriteDekId),
    the automatic rebase needs the server's copy under that key, and a write
    the core's rule refuses keeps its conflict.
    Review 8 B1: the automatic rebase seals only under the core's successor
    of the change's own key: a copy under another tree's key (a move, honest
    or forged by a read member with the server) stays a conflict, nothing
    sealed; Keep (the user's choice) seals under the folder's write key."""
    out = _outcome()
    moved = out["no_successor"]
    assert moved["count"] == 0 and moved["conflict"] and moved["sealed"] == [], moved
    assert moved["queued"] == {"version": 3, "base_version": 2,
                               "base_payload_hash": "h2-01JD00000000000000000000OL-v1"}, moved
    # The team log's folder: its current key, also from the replaced key's copy.
    team = out["team_old_key_copy"]
    assert team["count"] == 1 and [x["key"] for x in team["sealed"]] == ["01JD00000000000000000000NW"], team
    # A write the core's rule refuses (sealed, then judged as the push judges
    # it) is not queued: the conflict stays as it was.
    refused = out["write_refused"]
    assert refused["count"] == 0 and refused["conflict"], refused
    assert refused["queued"] == {"version": 3, "base_version": 2,
                                 "base_payload_hash": "h2-01JD00000000000000000000OL-v1"}, refused
    keep = out["keep"]
    assert keep["moved_key"] == {"conflict": False, "sealed": [["01JD00000000000000000000OT", 4]],
                                 "queued": [4, 3, "h3-01JD00000000000000000000OT-desk-edit"]}, keep["moved_key"]
    assert keep["write_refused"]["conflict"] and keep["write_refused"]["queued"] == [
        3, 2, "h2-01JD00000000000000000000OL-v1"], keep["write_refused"]
    # Review 8 note E1: the folder's write key not held here: nothing sealed.
    not_held = keep["write_key_not_held"]
    assert not_held == {"conflict": True, "sealed": [], "queued": [3, 2, "h2-01JD00000000000000000000OL-v1"]}, not_held
    # ... and Keep waits for the successor of the change's own key (the core's wait).
    assert keep["waits"] == not_held, keep["waits"]


def test_a_pull_keeps_only_the_changes_own_base_with_its_conflict():
    assert _outcome()["reconcile"] == {
        "held_base": 2,
        "held_other": "none",  # another copy held here is not what the change was made on
        "held_other_prior_base": 2,
        "nothing_held": "none",
        "held_base_version_other_hash": "none",  # the base's version, another copy: not the base
    }


def test_keep_mine_puts_the_change_on_top_of_the_servers_version():
    keep = _outcome()["keep"]
    on_top = [4, 3, "h3-01JD00000000000000000000NW-desk-edit"]
    # Another content: the user chose to keep theirs, sealed under the current key.
    assert keep["edited"] == {"conflict": False, "sealed": [["01JD00000000000000000000NW", 4]], "queued": on_top}
    # A conflict a push met names the server's version and hash only: the same.
    assert keep["named_only"] == keep["edited"]
    # A refusal of the team log (no server version) and a conflict not chosen stay.
    for case in ("refused", "not_chosen"):
        assert keep[case] == {"conflict": True, "sealed": [], "queued": [3, 2, "h2-01JD00000000000000000000OL-v1"]}, (
            case, keep[case])


def test_a_folder_rebases_only_over_its_own_name():
    """Review 1 B2 (A1): a folder's content is its name: the re-key of the
    same name is rebased; another member's rename of it stays a conflict."""
    out = _outcome()
    assert out["folder_rekeyed"]["count"] == 1 and not out["folder_rekeyed"]["conflict"], out["folder_rekeyed"]
    [sealed] = out["folder_rekeyed"]["sealed"]
    assert sealed["key"] == "01JD00000000000000000000NW" and sealed["content"] == {"name": "Ops-web"}, sealed
    renamed = out["folder_renamed"]
    assert renamed["count"] == 0 and renamed["conflict"] and renamed["sealed"] == [], renamed
    assert renamed["queued"]["version"] == 3 and renamed["queued"]["base_version"] == 2, renamed


def test_an_equivocated_base_is_no_base():
    """Review 1 B2 (A2): the page holds a copy of the base's version with
    another hash; the server's newer copy re-keys that content. Not the
    change's base: no base kept, nothing rebased, the conflict stays."""
    out = _outcome()
    assert out["reconcile"]["held_base_version_other_hash"] == "none"
    assert out["equivocated_base"] == {"count": 0, "conflict": True, "sealed": 0}


def test_the_conflict_keeps_the_newest_copy_seen():
    """Review 1 B1: a server that serves an older copy (rolled back) does not
    lower what the page has seen; a newer signed copy raises it."""
    seen = _outcome()["seen"]
    assert seen["first"] == [4, "h4-01JD00000000000000000000NW-desk-edit", False]
    assert seen["rolled"] == seen["first"]
    assert seen["newer"] == [5, "h5-01JD00000000000000000000NW-v1", False]
    # Review 6 (C4): the held copy is seen, a newer one than the server serves.
    assert seen["held_newer"] == [4, "h4-01JD00000000000000000000NW-desk-edit", False]
    # Review 6 B1: a kept version the server cannot hold is no floor.
    assert seen["poisoned"] == [3, "h3-01JD00000000000000000000NW-v1", False]


def test_keep_mine_goes_above_every_version_seen_or_held():
    keep = _outcome()["keep"]
    assert keep["above_seen"]["queued"] == [6, 3, "h3-01JD00000000000000000000NW-desk-edit"], keep["above_seen"]
    assert keep["above_held"]["queued"] == [7, 3, "h3-01JD00000000000000000000NW-desk-edit"], keep["above_held"]
    assert keep["above_sent"]["queued"] == [8, 3, "h3-01JD00000000000000000000NW-desk-edit"], keep["above_sent"]


def test_keep_mine_never_goes_above_what_the_server_holds():
    """Review 6 B1: the version a refusal names is unsigned. Keep put the
    change one above it, with no bound: one lie (server_version 2^31-1) and
    the user's Keep queued a write at 2^31, which the server refuses (HTTP
    422) on every Retry, also once honest again; no longer a conflict, it had
    no way out. A version the server cannot hold is no base and no floor, a
    base by version only (no hash) is none, and one above the top is not
    sealed: the conflict stays ('Use the server's version' is its way out)."""
    keep = _outcome()["keep"]
    stays = {"conflict": True, "sealed": [], "queued": [3, 2, "h2-01JD00000000000000000000OL-v1"]}
    for case in ("lied_top", "lied_above", "lied_negative", "lied_no_hash"):
        assert keep[case] == stays, (case, keep[case])
    assert keep["lied_seen"] == keep["edited"], keep["lied_seen"]


def test_a_write_resealed_under_the_successor_keeps_every_key_of_its_data():
    """Review 2 B1: the page's own write held under a replaced folder key is
    sealed again under the successor as it is - the phone's notes in its data
    stay (the merged view the page edits keeps only the fields)."""
    again = _outcome()["successor_reseal"]
    assert again["key"] == "01JD00000000000000000000NW" and again["version"] == 4, again
    assert again["meta"] == {"name": "vpn"}, again
    assert again["data"] == {"fields": [{"key": "password", "value": "v1", "sensitive": True}],
                             "notes": "from the phone"}, again


def test_a_change_of_who_may_write_is_no_re_key():
    """Review 2 B2: an admin restricts the item to owner_only (a version of
    its own, the same plaintext); the owner's page had an edit queued while it
    was shared. Rebased over, the edit put 'shared' back with no prompt. The
    policy is compared (a missing one is owner_only on both sides): a
    policy-only change stays a conflict either way; the same policy is a
    re-key."""
    out = _outcome()
    for case in ("policy_changed", "policy_opened"):
        assert out[case]["count"] == 0 and out[case]["conflict"] and out[case]["sealed"] == [], (case, out[case])
    assert out["policy_default"]["count"] == 1 and not out["policy_default"]["conflict"], out["policy_default"]


def test_the_rebase_seals_under_the_key_the_team_log_names():
    """Review 2 B3: with a team log the page trusts, the key the change goes
    out under is the one the log names for the folder now (the core's
    reseal_targets with the team), with no archive to prove it. In a pull the
    queue's reseal already moves the change there; this is the rebase's own
    choice, as Keep uses it too."""
    out = _outcome()
    team = out["team_rekeyed"]
    assert team["count"] == 1 and not team["conflict"], team
    [sealed] = team["sealed"]
    assert sealed["key"] == "01JD00000000000000000000NW" and sealed["version"] == 4, sealed


def test_a_team_log_the_page_does_not_trust_steers_no_key():
    """Review 3 B3: the key choice takes the team log only when the core
    trusts it (team_log_trusted: a confirmed genesis, no refusal). A log it
    does not trust names a key the page does not hold (or the replaced key
    the removed member holds) over the successor a signed archive proves;
    the change is rebased under that successor all the same. Review 7 B1:
    in a folder the log names, a write takes the log's current key, as any
    edit made now does (untrusted_team_folder: not here, the conflict
    waits); the case is a key of another folder of the log."""
    out = _outcome()
    untrusted = out["untrusted_team"]
    assert untrusted["count"] == 1 and not untrusted["conflict"], untrusted
    [sealed] = untrusted["sealed"]
    assert sealed["key"] == "01JD00000000000000000000NW" and sealed["version"] == 4, sealed
