"""N4 on the web, the rules of the second look at an open question (the page's own functions, real crypto).

tests/test_r13_web_rebase_over_rekey.py runs the page against the real server;
here the server's copy is whatever a lying or honest server could serve.
Package 3.2: a pull asks by number, hash, folder and delete mark. The second
look (settleWebQuestions) opens the texts and ends the questions that are
none; it seals nothing and asks nothing. Each of its guards has its case:

* the same content as the copy the change was made on, under the folder's new
  key: the server's copy becomes the copy it is made on, the change stays as it
  lies and waits to be sent; the same content as the change itself: arrived;
* another content (a real edit), the same content in another folder, a copy
  the page cannot open, no copy of the change's own base: the question stays;
* a pull keeps, as the question's base, only the copy of the change's own
  base (version and hash), never another copy it holds;
* only over the newest copy the page has seen of the id (review 1 B1): a
  server that rolls the id back to an older copy, names a newer version, or
  serves two copies of one version gets the question;
* "the same content" is all of it: a rename, a tag or another meta key, a
  folder's new name each stay a question (review 1 B2);
* only a copy its writer may write there by today's log, that the pull took;
* only where both keys are for the same readers: one shared folder of the
  confirmed log, or both this account's own (reviews 7 and 8 B1: a copy under
  another tree's key is a move, honest or forged, that the user answers).

"Keep my changes" makes the server's copy the one the change is made on and
seals nothing. The key, the number and the signature are given right before
the request (webOutgoing), and only there: the last tests here.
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
  context.webSignedRow = row => row;
  context.sealVaultObject = async obj => {
    sealed.push({ version: obj.version, raw: obj.rawPayload,
                  key: context.payloadDekId({ ...obj, payload: b64(obj.rawPayload) }) });
    return { id: obj.id, object_type: obj.object_type, version: obj.version, parent_ref: obj.parent_ref,
             is_deleted: obj.is_deleted || 0, payload: 'resealed', payload_hash: `r${obj.version}` };
  };
  context.saveWebDirtyState = async () => {};
  context.renderWebSyncConflicts = () => {};
  let successors = { [OLD]: NEW };
  let trusted = false;
  context.resealContext = () => ({ trusted, lost: {}, successors, held: Object.keys(page('state').deks) });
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
                                  mine = local, own = base, signer = OWN,
                                  kek = [OLD, NEW] } = {}) {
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
    state.kekDekIds = kek;
    sealed.length = 0;
    const count = await context.settleWebQuestions(s);
    const queued = state.outbox[id];
    if (queued && (sealed.length || queued.payload !== mine.payload || queued.version !== mine.version)) {
      throw new Error('the second look changed the text or its number');
    }
    return { count, conflict: Boolean(state.syncConflicts[id]),
             queued: queued ? [queued.base_version ?? null, queued.base_payload_hash ?? null] : null };
  }
  const out = {};
  out.rekeyed = await rebase(item(3, NEW, 'v1'));
  // The change itself, sealed again by another device of this account: it has arrived.
  out.arrived = await rebase(item(4, NEW, 'web-edit'));
  out.edited = await rebase(item(3, NEW, 'desk-edit'));
  out.unopened = await rebase(item(3, OTHER, 'v1'));
  out.moved = await rebase(item(3, NEW, 'v1', { parent_ref: '01JF0000000000000000000002' }));
  // The server copy names a key the page holds (NEW) but NEW does not open it.
  out.unopened_held_key = await rebase({ ...item(3, NEW, 'v1'), payload_hash: 'h3-forged',
    payload: b64(context.encryptEntryPayload({ name: 'vpn', tags: [], fields: [{ key: 'password', value: 'v1',
      sensitive: true }] }, NEW, E, 3, key(9), s)) });
  out.deleted = await rebase(item(3, NEW, 'v1', { is_deleted: 1 }));
  out.no_base = await rebase(item(3, NEW, 'v1'), { withBase: false });
  // Reviews 7 and 8 B1: the server's copy under a key for other readers (a
  // folder moved into another key tree seals its items again under that tree's
  // key, OTHER): a move, honest or forged, is a question for the user.
  out.other_readers = await rebase(item(3, OTHER, 'v1'), { deks: { [NEW]: keys[NEW], [OTHER]: keys[OTHER] } });
  // Review 6 (C8): a change made on a tombstone (a restore) is no change of
  // the content a re-key sealed again: its base is not compared, nothing rebased.
  out.tombstone_base = await rebase(item(3, NEW, 'v1'), { own: { ...base, is_deleted: 1 } });
  // The readers of a shared folder's keys are the confirmed log's. The writer's
  // authority under a log is the core's: the real-server tests pin both its
  // refusal (the forged copies) and its acceptance (a member's edit over the
  // admin's re-key, review 5 B1); the stub log here has none, so these cases
  // take every writer as accepted.
  const writesNotToSeal = context.writesNotToSeal;
  context.writesNotToSeal = () => new Set();
  successors = {};
  trusted = true;
  const teamOf = (gens, folder = F) => ({ folders: { [folder]: gens.map(k => [k]) },
                                          dekIndex: Object.fromEntries(gens.map((k, i) => [k, [folder, i]])) });
  page('state').teamLog = { team: teamOf([OLD, NEW]) };
  const shared = { kek: [] };  // a folder shared with this account: no key of it is its own
  out.team_rekeyed = await rebase(item(3, NEW, 'v1'), shared);
  out.team_old_key_copy = await rebase(item(3, OLD, 'v1'), shared);
  // ... a key the log does not name (a private one of the colleague's), and one of another folder.
  const both = { deks: { [NEW]: keys[NEW], [OTHER]: keys[OTHER] } };
  out.team_other_key = await rebase(item(3, OTHER, 'v1'), { ...shared, ...both });
  page('state').teamLog.team.dekIndex[OTHER] = ['01JF0000000000000000000009', 0];
  out.team_other_folder = await rebase(item(3, OTHER, 'v1'), { ...both, kek: [OLD, NEW, OTHER] });
  // Review 3 B3: a log that is not confirmed names no readers (a forged one
  // would name NEW beside OLD): only this account's own keys count then.
  trusted = false;
  out.untrusted_team = await rebase(item(3, NEW, 'v1'), shared);
  out.untrusted_team_own_keys = await rebase(item(3, NEW, 'v1'));
  page('state').teamLog = null;
  context.writesNotToSeal = writesNotToSeal;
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
    out.equivocated_base = { count: await context.settleWebQuestions(s),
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
  // Package 3.2: which copy a question is about, and what else a pull does.
  {
    const about = (server, prior = {}, sent = {}) => {
      const r = context.reconcileWebDirtyState([server], { [server.id]: server.id === E ? local : dek }, prior, sent, { [E]: base });
      const asked = r.conflicts[server.id];
      return { r, asked, brief: [asked ? asked.server_object.payload_hash : null, r.outbox[server.id]?.base_version ?? null,
                                 r.twoVersions.length] };
    };
    const dek = { id: OTHER, object_type: 'dek', version: 1, payload: 'mine', payload_hash: 'mine', parent_ref: null };
    const v4 = item(4, NEW, 'desk-edit');
    const first = about(v4).asked;
    const refusedAt = version => { page('state').webPendingWrites = version ? { [E]: { version } } : {}; };
    refusedAt(6);  // the server named version 6 when it refused the change
    const named = about(v4).asked.seen.version;
    refusedAt(2 ** 40);  // ... and one no server can hold: a lie, no version
    const lied = about(v4).asked.seen.version;
    refusedAt(null);
    out.asks = {
      older: about(item(3, NEW, 'v1'), { [E]: first }).brief,
      same_number_other_copy: about(item(4, NEW, 'v1'), { [E]: first }).brief,
      newer: about(item(5, NEW, 'v1'), { [E]: first }).brief,
      sent_by_me: about(item(4, NEW, 'typed first', { signer: OWN }), {}, { [E]: [[4, `h4-${NEW}-typed first`]] }).brief,
      sent_by_another: about(item(4, NEW, 'typed first', { signer: BOB }), {}, { [E]: [[4, `h4-${NEW}-typed first`]] }).brief,
      key_of_mine: Object.keys(about({ ...dek, payload_hash: 'wrapped again', signer: OWN }).r.outbox).length,
      key_of_another: Object.keys(about({ ...dek, payload_hash: 'other', signer: BOB }).r.outbox).length,
      named, lied,
    };
  }
  // Keep my changes (the user's choice): the server's copy the question names
  // is the one my change is made on now; the change itself stays as it lies.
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
    if (sealed.length || queued.payload !== local.payload) throw new Error('Keep sealed something');
    return { conflict: Boolean(state.syncConflicts[E]),
             queued: [queued.version, queued.base_version ?? null, queued.base_payload_hash ?? null] };
  };
  const edited = item(3, NEW, 'desk-edit');
  out.keep = {
    edited: await keep(edited),
    named_only: await keep({ id: E, version: 3, payload_hash: edited.payload_hash }),
    refused: await keep({ id: E, version: null, payload_hash: null }),
    refused_held: await keep({ id: E, version: null, payload_hash: null }, [E], { held: edited }),
    no_key_here: await keep(edited, [E], { deks: {} }),
    not_chosen: await keep(edited, []),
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
  };
  // The sender: number, key and signature, right before the request.
  let folderKey = NEW;  // the key the folder it lies in has now
  context.resolveWriteDekId = () => folderKey;
  const goes = async (row, { deks = { [NEW]: keys[NEW] }, sent = [], held = null } = {}) => {
    const state = page('state');
    state.deks = deks;
    state.supersededDeks = { [OLD]: keys[OLD] };
    state.syncObjects = held ? { [E]: held } : {};
    state.outboxSent = { [E]: sent };
    sealed.length = 0;
    try {
      const out = await context.webOutgoing(row, {}, s);
      const whole = sealed.map(x => context.openWebCopy(
        { ...row, version: x.version, payload: b64(x.raw) }, state.deks, s, true).data.fields[0].value);
      return { version: out.version, key: sealed.length ? sealed[0].key : context.payloadDekId(out), sealed: whole,
               base: [out.base_version, out.base_payload_hash] };
    } catch (err) {
      if (!err.webStays) throw err;
      return { waits: (err.message.match(/^sync\.\S+/) || ['no number'])[0] };
    }
  };
  context.t = (name, values) => `${name} ${JSON.stringify(values || {})}`;
  {
    const current = { ...item(4, NEW, 'web-edit'), base_version: 3, base_payload_hash: 'h3' };
    out.goes = {
      as_it_lies: await goes(current),
      as_it_lies_again: await goes(current, { sent: [[4, current.payload_hash]] }),
      not_above_its_base: await goes({ ...current, base_version: 4 }),
      number_used: await goes(current, { sent: [[4, 'x4'], [7, 'x7']] }),
      old_key: await goes(local),
      last_number: await goes({ ...current, base_version: 2147483647 }),
    };
    successors = { [OLD]: LATER };  // the folder's newest key is not here yet
    folderKey = LATER;
    out.goes.waits = await goes(local, { deks: { [OLD]: keys[OLD] } });
    folderKey = NEW;
    // Whom it was typed for: the key in its header, by the confirmed log; and
    // the shared folder it lies in now (`above`; null: in none).
    const { webTeamLogJudges, webTeamFolderAbove } = context;
    context.webTeamLogJudges = () => true;
    context.SezamTeamLog = { mayHoldKey: () => true };
    let above = F;
    context.webTeamFolderAbove = () => above;
    trusted = true;
    successors = { [OLD]: NEW };
    const logged = async (named, place, options = {}) => {
      page('state').teamLog = { team: teamOf(named) };
      above = place;
      return goes(local, { deks: { [OLD]: keys[OLD], [NEW]: keys[NEW] }, ...options });
    };
    out.goes.shared = await logged([OLD, NEW], F);
    out.goes.shared_text_in_a_private_place = await logged([OLD, NEW], null);
    out.goes.shared_text_in_another_shared_place = await logged([OLD, NEW], '01JF0000000000000000000009');
    out.goes.private_text = await logged([OTHER], null);
    out.goes.private_text_in_a_shared_place = await logged([OTHER], F);
    out.goes.private_text_whose_key_became_a_folders = await logged([NEW], null);
    // An item with a key of its own (tier 2) keeps it in every folder, or gets
    // the one a re-key put in its place; never a shared folder's.
    page('state').entries = { [E]: { id: E, dekId: OLD, tier: 2 } };
    folderKey = OTHER;
    out.goes.own_key = await logged([OTHER], null);
    out.goes.own_key_became_a_folders = await logged([NEW], null);
    page('state').entries = {};
    folderKey = NEW;
    // The log names the folder's newest key where no archive does; a log not
    // confirmed names nothing, and the archives count alone.
    successors = {};
    out.goes.shared_no_archive = await logged([OLD, NEW], F);
    successors = { [OLD]: NEW };
    trusted = false;
    context.webTeamFolderAbove = () => null;
    out.goes.log_not_confirmed = await logged([OLD, LATER], F);
    trusted = true;
    out.goes.no_key_named = await goes({ ...local, payload: '' });
    page('state').teamLog = null;
    trusted = false;
    Object.assign(context, { webTeamLogJudges, webTeamFolderAbove, SezamTeamLog: undefined });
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
    const raw = again.raw;
    const metaLen = new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getUint32(0, false);
    const opened = kind => context.decryptEnvelope(kind === KIND.ENTRY_META ? raw.slice(4, 4 + metaLen)
      : raw.slice(4 + metaLen), E, 4, { [NEW]: keys[NEW] }, s, kind);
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


OLD, NEW, OTHER = (f"01JD00000000000000000000{end}" for end in ("OL", "NW", "OT"))
MADE_ON = [2, f"h2-{OLD}-v1"]


def _moved(out: dict, case: str, base: list) -> None:
    assert out[case] == {"count": 1, "conflict": False, "queued": base}, (case, out[case])


def test_a_question_ends_only_over_the_same_content():
    out = _outcome()
    # The re-key's copy: it becomes the copy the change is made on.
    _moved(out, "rekeyed", [3, f"h3-{NEW}-v1"])
    # The change itself came back under another number and key: it has arrived.
    assert out["arrived"] == {"count": 1, "conflict": False, "queued": None}, out["arrived"]
    # Everything else stays the question it was, the change as queued.
    stays = ("edited", "unopened", "moved", "deleted", "no_base", "renamed", "tagged", "meta",
             "rolled_back", "named_above", "equivocated", "nothing_seen", "policy_changed", "policy_opened", "notes",
             "equivocated_x_first", "foreign_signer", "foreign_signer_old_key", "not_applied",
             "nothing_applied", "log_refused", "tombstone_base", "team_other_key", "team_other_folder",
             "untrusted_team", "other_readers", "unopened_held_key")
    # Review 4 B1: the replaced key's copy with the base's content, signed by
    # this account, is one (so foreign_signer_old_key stays for its signer).
    _moved(out, "own_signer_old_key", [3, f"h3-{OLD}-v1"])
    for case in stays:
        assert out[case] == {"count": 0, "conflict": True, "queued": MADE_ON}, (case, out[case])


def test_both_keys_are_for_the_same_readers():
    """Reviews 7 and 8 B1, 3 B3: a copy under another tree's key is no re-key.
    Of a shared folder the confirmed log says which keys are its own; a log
    that is not confirmed says nothing, and this account's own keys are its own."""
    out = _outcome()
    _moved(out, "team_rekeyed", [3, f"h3-{NEW}-v1"])
    _moved(out, "team_old_key_copy", [3, f"h3-{OLD}-v1"])
    _moved(out, "untrusted_team_own_keys", [3, f"h3-{NEW}-v1"])
    for case in ("team_other_key", "team_other_folder", "untrusted_team", "other_readers"):
        assert out[case]["conflict"], (case, out[case])


def test_a_pull_keeps_only_the_changes_own_base_with_its_question():
    assert _outcome()["reconcile"] == {
        "held_base": 2,
        "held_other": "none",  # another copy held here is not what the change was made on
        "held_other_prior_base": 2,
        "nothing_held": "none",
        "held_base_version_other_hash": "none",  # the base's version, another copy: not the base
    }


def test_a_question_is_about_the_newest_copy_of_another():
    """Package 3.2: an older copy, or another one of the same number, never
    takes the place of the copy a question is about (two versions are told);
    a copy I sent and signed is no question at all; a key I signed ends the
    queued one, as the rest seals under it."""
    asks = _outcome()["asks"]
    theirs = f"h4-{NEW}-desk-edit"
    assert asks["older"] == [theirs, 2, 0] and asks["same_number_other_copy"] == [theirs, 2, 1], asks
    assert asks["newer"] == [f"h5-{NEW}-v1", 2, 0], asks
    assert asks["sent_by_me"] == [None, 4, 0] and asks["sent_by_another"] == [f"h4-{NEW}-typed first", 2, 0], asks
    assert (asks["key_of_mine"], asks["key_of_another"]) == (0, 1), asks
    # A refusal's higher number is seen too, but none that no server can hold.
    assert (asks["named"], asks["lied"]) == (6, 4), asks


def test_keep_mine_builds_on_the_servers_copy_and_seals_nothing():
    keep = _outcome()["keep"]
    on_theirs = {"conflict": False, "queued": [3, 3, f"h3-{NEW}-desk-edit"]}
    as_it_was = {"conflict": False, "queued": [3, *MADE_ON]}
    # Another content: the user chose to keep mine; also with no key here at all.
    assert keep["edited"] == keep["named_only"] == keep["no_key_here"] == keep["refused_held"] == on_theirs, keep
    # A refusal that names no copy, and none is held here: Retry only sends it again.
    assert keep["refused"] == as_it_was, keep["refused"]
    assert keep["not_chosen"] == {"conflict": True, "queued": [3, *MADE_ON]}, keep["not_chosen"]


def test_keep_mine_builds_on_no_copy_the_server_cannot_hold():
    """Review 6 B1: the version a refusal names is unsigned. One lie
    (server_version 2^31-1, or a version with no hash) and the kept change was
    refused (HTTP 422, 426) on every Retry with no way out: the question stays
    ('Use the server's version' is its way out)."""
    keep = _outcome()["keep"]
    for case in ("lied_top", "lied_above", "lied_negative", "lied_no_hash"):
        assert keep[case] == {"conflict": True, "queued": [3, *MADE_ON]}, (case, keep[case])


def test_what_a_change_goes_out_as_is_decided_right_before_the_request():
    """Its number above its base and above every number sent with other bytes,
    under the folder's key of now; as it lies when it is so already."""
    goes = _outcome()["goes"]
    lies = {"version": 4, "key": NEW, "sealed": [], "base": [3, "h3"]}
    assert goes["as_it_lies"] == goes["as_it_lies_again"] == lies, goes
    assert goes["not_above_its_base"] == {"version": 5, "key": NEW, "sealed": ["web-edit"], "base": [4, "h3"]}, goes
    assert goes["number_used"] == {"version": 8, "key": NEW, "sealed": ["web-edit"], "base": [3, "h3"]}, goes
    # The folder was re-keyed: under the new key, never the one the removed member holds.
    assert goes["old_key"] == {"version": 3, "key": NEW, "sealed": ["web-edit"], "base": MADE_ON}, goes
    # The new key is not here yet, or there is no number above: it stays, named.
    assert goes["waits"] == {"waits": "sync.pending.waits_for_own_key"}, goes
    assert goes["last_number"] == {"waits": "no number"}, goes


def test_a_change_goes_only_where_the_same_people_read():
    """The key in its header says for whom it was typed. Where others read the
    folder it lies in now, it stays, named; and a private text never gets the
    key of a shared folder, whatever key an archive names after its own."""
    goes = _outcome()["goes"]
    anew = {"version": 3, "key": NEW, "sealed": ["web-edit"], "base": MADE_ON}
    assert goes["shared"] == goes["private_text"] == anew, goes
    assert goes["shared_no_archive"] == goes["log_not_confirmed"] == anew, goes
    for case in ("shared_text_in_a_private_place", "shared_text_in_another_shared_place",
                 "private_text_in_a_shared_place"):
        assert goes[case] == {"waits": "sync.pending.no_place"}, (case, goes[case])
    as_it_lay = {**anew, "key": OLD, "sealed": []}
    assert goes["private_text_whose_key_became_a_folders"] == goes["own_key_became_a_folders"] == as_it_lay, goes
    assert goes["own_key"] == anew, goes
    assert goes["no_key_named"] == {"waits": "sync.pending.not_opened"}, goes


def test_a_folder_is_the_same_only_under_its_own_name():
    """Review 1 B2 (A1): a folder's content is its name: the re-key of the
    same name is no question; another member's rename of it stays one."""
    out = _outcome()
    _moved(out, "folder_rekeyed", [3, f"n3-{NEW}-Ops"])
    assert out["folder_renamed"] == {"count": 0, "conflict": True, "queued": [2, f"n2-{OLD}-Ops"]}, out["folder_renamed"]


def test_an_equivocated_base_is_no_base():
    """Review 1 B2 (A2): the page holds a copy of the base's version with
    another hash; the server's newer copy re-keys that content. Not the
    change's base: no base kept, the question stays."""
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


def test_a_write_resealed_under_the_successor_keeps_every_key_of_its_data():
    """Review 2 B1: the page's own write held under a replaced folder key is
    sealed again under the successor as it is - the phone's notes in its data
    stay (N4 review 2: they were lost on every re-key)."""
    again = _outcome()["successor_reseal"]
    assert again["key"] == "01JD00000000000000000000NW" and again["version"] == 4, again
    assert again["meta"] == {"name": "vpn"}, again
    assert again["data"] == {"fields": [{"key": "password", "value": "v1", "sensitive": True}],
                             "notes": "from the phone"}, again


def test_a_change_of_who_may_write_is_no_re_key():
    """Review 2 B2: an admin restricts the item to owner_only (a version of
    its own, the same plaintext); the owner's page had an edit queued while it
    was shared. Built on it, the edit put 'shared' back with no question. The
    policy is compared (a missing one is owner_only on both sides): a
    policy-only change stays a question either way; the same policy is a
    re-key."""
    out = _outcome()
    for case in ("policy_changed", "policy_opened"):
        assert out[case]["count"] == 0 and out[case]["conflict"], (case, out[case])
    _moved(out, "policy_default", [3, f"h3-{NEW}-v1"])
