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
* "Keep my changes" (the user's explicit choice) puts a chosen conflict's
  change on top of the server's version, whatever its content; a refusal of
  the team log (no server version) is not a version to build on.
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
  const item = (version, dekId, password, extra = {}) => {
    const content = { name: 'vpn', tags: [], fields: [{ key: 'password', value: password, sensitive: true }] };
    const payload = b64(context.encryptEntryPayload(content, dekId, E, version, keys[dekId], s));
    return { id: E, object_type: 'entry', version, payload, payload_hash: `h${version}-${dekId}-${password}`,
             parent_ref: F, is_deleted: 0, ...extra };
  };
  // Stubs: what the rebase seals (signing needs no keypair here), saving,
  // rendering, and the core's input (the archive OLD -> NEW, both held).
  const sealed = [];
  context.sealVaultObject = async obj => {
    sealed.push({ id: obj.id, version: obj.version, key: obj.dekId, content: obj.payloadData });
    return { id: obj.id, object_type: obj.object_type, version: obj.version, parent_ref: obj.parent_ref,
             is_deleted: obj.is_deleted || 0, payload: 'resealed', payload_hash: `r${obj.version}` };
  };
  context.saveWebDirtyState = async () => {};
  context.renderWebSyncConflicts = () => {};
  let successors = { [OLD]: NEW };
  context.resealContext = () => ({ trusted: false, successors, held: Object.keys(page('state').deks) });
  const base = item(2, OLD, 'v1');
  const local = { ...item(3, OLD, 'web-edit'), base_version: 2, base_payload_hash: base.payload_hash };
  async function rebase(server, { withBase = true, deks = { [NEW]: keys[NEW] } } = {}) {
    const state = page('state');
    state.deks = deks;
    state.supersededDeks = { [OLD]: keys[OLD] };
    state.outbox = { [E]: local };
    state.outboxSent = { [E]: [[3, local.payload_hash]] };
    state.syncConflicts = { [E]: { local_object: local, server_object: server, detected_at: 1,
                                   ...(withBase ? { base_object: base } : {}) } };
    sealed.length = 0;
    const count = await context.rebaseWebConflictsOverUnchangedContent(s);
    const queued = state.outbox[E];
    return { count, conflict: Boolean(state.syncConflicts[E]), sealed: [...sealed],
             queued: { version: queued.version, base_version: queued.base_version ?? null,
                       base_payload_hash: queued.base_payload_hash ?? null } };
  }
  const out = {};
  out.rekeyed = await rebase(item(3, NEW, 'v1'));
  out.edited = await rebase(item(3, NEW, 'desk-edit'));
  out.unopened = await rebase(item(3, OTHER, 'v1'));
  out.moved = await rebase(item(3, NEW, 'v1', { parent_ref: '01JF0000000000000000000002' }));
  out.deleted = await rebase(item(3, NEW, 'v1', { is_deleted: 1 }));
  out.no_base = await rebase(item(3, NEW, 'v1'), { withBase: false });
  successors = { [OLD]: LATER };  // the folder's newest key is not here yet
  out.waits = await rebase(item(3, NEW, 'v1'));
  successors = { [OLD]: NEW };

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
  };
  // Keep my changes (the user's choice): on top of the server's version the
  // conflict names, whatever its content; a refusal (no server version) stays.
  context.retryAllWebDirtyObjects = async () => {};
  const keep = async (server, ids = [E]) => {
    const state = page('state');
    state.deks = { [NEW]: keys[NEW] };
    state.supersededDeks = { [OLD]: keys[OLD] };
    state.outbox = { [E]: local };
    state.outboxSent = { [E]: [[3, local.payload_hash]] };
    state.syncConflicts = { [E]: { local_object: local, server_object: server, detected_at: 1 } };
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
  };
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
    for case in ("edited", "unopened", "moved", "deleted", "no_base", "waits"):
        assert out[case]["count"] == 0 and out[case]["conflict"], (case, out[case])
        assert out[case]["sealed"] == [], (case, out[case])
        assert out[case]["queued"]["version"] == 3 and out[case]["queued"]["base_version"] == 2, (case, out[case])


def test_a_pull_keeps_only_the_changes_own_base_with_its_conflict():
    assert _outcome()["reconcile"] == {
        "held_base": 2,
        "held_other": "none",  # another copy held here is not what the change was made on
        "held_other_prior_base": 2,
        "nothing_held": "none",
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
