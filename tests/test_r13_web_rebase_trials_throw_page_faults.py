"""N4 on the web: the rebase's two trials take only their own outcomes as "no".

The rebase of a queued change over a re-key (web-rebase, N4) tries two
things that may fail as an expected outcome, and its catches gave up with
null on every error (docs/METRICS_RATCHET.json counted them as swallowing
catches above the ceiling of review 10):

* openWebCopyOrNull, the trial decrypt: a copy sealed under a key the page
  does not hold, an envelope those keys do not open, a frame or header that
  is no envelope (libsodium throws a TypeError for a ciphertext too short)
  is "does not open" (null), and so is a copy sealed with the right key
  whose plaintext is not JSON (a SyntaxError) or shorter than its frame (a
  RangeError): a write member can seal those, and a pull that failed on them
  would fail on every try. A ReferenceError (a name the page does not define)
  is the one class a copy's data cannot cause: it is thrown, not taken for a
  copy that does not open (the conflict stayed and nothing said why);
* webRebaseWriteKey: resolveWriteDekId throws when the page cannot tell the
  key a write into the folder takes now - the folder's current key not held
  yet or a refused log (teamLogRefused), a key dated in the future
  (folderKeyFromFuture), a folder it does not show, its own folder it cannot
  read, a personal folder's key not here, a folder walk that does not end
  (folderKeyUnknown) - and that is null: the conflict stays. Any other error
  is thrown, as at push.

The page's own functions, real crypto (app.js loaded whole, as
tests/test_r13_web_rebase_over_rekey_rules.py).
"""

from __future__ import annotations

import json
import subprocess

from tests.node_support import node_cmd
from tests.test_review_web import ROOT, VENDOR, pytestmark  # noqa: F401

APP_JS = ROOT / "web" / "static" / "js" / "app.js"

HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const { webcrypto } = require('crypto');
const context = {
  console, setTimeout, clearTimeout, setInterval, clearInterval,
  // No DataView of this realm: the page's own throws the page's RangeError,
  // as in a browser (the trial tells error classes by instanceof).
  TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, Promise,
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
  const K = '01JD00000000000000000000K1';
  const E = '01JE0000000000000000000001', F = '01JF0000000000000000000001', G = '01JF0000000000000000000003';
  const OWN = '01JU000000000000000000000W', BOB = '01JU000000000000000000000B';
  const keys = { [K]: key(1) };
  const b64 = bytes => Buffer.from(bytes).toString('base64');
  const item = (version, parent_ref = F) => ({
    id: E, object_type: 'entry', version, parent_ref, is_deleted: 0, payload_hash: `h${version}`,
    payload: b64(context.encryptEntryPayload({ name: 'vpn', tags: [], fields: [] }, K, E, version, keys[K], s)),
  });
  // What a call gives: its value, or the class and message of what it threw.
  const outcome = fn => {
    try {
      const value = fn();
      return { value: value === undefined ? null : value };
    } catch (err) {
      return { thrown: err?.constructor?.name || String(err), message: err?.message ?? null };
    }
  };
  const out = {};

  // 1. openWebCopyOrNull (`whole` as webCopiesHoldTheSameContent calls it;
  // rebasedOnWebServerCopy calls it without).
  const opens = (obj, held, whole = true) => outcome(() => page('openWebCopyOrNull')(obj, held, s, whole) !== null);
  // An envelope sealed with the right key over `padded` (the plaintext as
  // padPlaintext frames it, or not), real AEAD and the page's own AAD.
  const sealRaw = (padded, kind, id, version) => {
    const nonce = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(
      context.Uint8Array.from(padded), page('buildAAD')(kind, K, id, version), null, nonce, keys[K]);
    const env = new context.Uint8Array(53 + ct.length);
    env.set([page('ENVELOPE_ALG'), page('SCHEMA_VERSION'), kind]);
    env.set(new TextEncoder().encode(K), 3);
    env.set(nonce, 29);
    env.set(ct, 53);
    return env;
  };
  const framed = text => page('padPlaintext')(new TextEncoder().encode(text));
  // An item whose meta envelope, sealed with the right key, holds `padded`.
  const itemWithMeta = padded => {
    const meta = sealRaw(padded, page('BLOB_KIND').ENTRY_META, E, 2);
    const data = sealRaw(framed('{"fields":[]}'), page('BLOB_KIND').ENTRY_DATA, E, 2);
    const payload = new Uint8Array(4 + meta.length + data.length);
    new DataView(payload.buffer).setUint32(0, meta.length, false);
    payload.set(meta, 4);
    payload.set(data, 4 + meta.length);
    return { ...item(2), payload: b64(payload) };
  };
  const nodeWith = padded => ({ id: G, object_type: 'node', version: 1, payload: b64(sealRaw(padded, page('BLOB_KIND').NODE_META, G, 1)) });
  // The trial's own: the right key opens it, and what it holds is no copy.
  // JSON.parse throws a SyntaxError for a plaintext that is not JSON, and
  // unpadPlaintext a RangeError for one shorter than its 2-byte frame: data
  // a write member (or the server, where AEAD does not bind it) can seal.
  // What openWebCopy itself throws for it: the class, and whether it is that
  // class of the page's realm (what the trial's instanceof sees).
  const cause = (obj, whole = true) => {
    try {
      page('openWebCopy')(obj, keys, s, whole);
      return { value: 'opened' };
    } catch (err) {
      const name = err?.constructor?.name;
      return { thrown: name, page_realm: /^[A-Za-z]+Error$/.test(name || '') && err instanceof page(name) };
    }
  };
  out.trial = {
    opens: opens(item(2), keys),
    key_not_held: opens(item(2), {}),
    other_key: opens(item(2), { [K]: key(9) }),
    // A header and no ciphertext: libsodium throws "ciphertext is too short" (a TypeError).
    too_short: (() => {
      const env = new Uint8Array(53);
      env.set([page('ENVELOPE_ALG'), page('SCHEMA_VERSION'), page('BLOB_KIND').NODE_META]);
      env.set(new TextEncoder().encode(K), 3);
      return opens({ id: G, object_type: 'node', version: 1, payload: b64(env) }, keys);
    })(),
    bad_frame: opens({ ...item(2), payload: b64(Uint8Array.of(0, 0, 1, 0, 1, 2)) }, keys),
  };
  const copies = {
    // A plaintext that is not JSON: a SyntaxError.
    node_not_json: nodeWith(framed('"x')),
    item_not_json: itemWithMeta(framed('{"name":')),
    // A plaintext shorter than its frame: a RangeError (DataView).
    node_short_frame: nodeWith([0]),
    item_short_frame: itemWithMeta([]),
  };
  out.copy_caused = {};
  for (const [name, obj] of Object.entries(copies)) {
    out.copy_caused[name] = {
      whole: { cause: cause(obj, true), trial: opens(obj, keys, true) },
      part: { cause: cause(obj, false), trial: opens(obj, keys, false) },
    };
  }
  // A fault of the page: a name it does not define (made in the page's realm).
  const sealed = item(2);
  const buildAAD = context.buildAAD;
  context.buildAAD = page('(() => () => aNameThePageDoesNotDefine)()');
  out.trial.page_fault = opens(sealed, keys);
  // ... and without `whole`, as rebasedOnWebServerCopy opens the change.
  out.trial.page_fault_part = opens(sealed, keys, false);
  context.buildAAD = buildAAD;

  // 2. webRebaseWriteKey: the folder walk of resolveWriteDekId, real.
  const state = page('state');
  state.userId = OWN;
  state.teamLog = null;
  state.teamLogRefusal = null;
  state.deks = { ...keys };
  state.supersededDeks = {};
  state.outbox = {};
  state.entries = {};
  const pass = { trusted: false, successors: {}, held: [K] };
  const writeKey = (parent_ref, nodes) => {
    state.nodes = nodes;
    state.syncObjects = { [E]: item(2, parent_ref) };
    return outcome(() => page('webRebaseWriteKey')({ ...item(3, parent_ref) }, { tier: 1 }, pass));
  };
  const ops = { [F]: { id: F, name: 'Ops', parent_ref: null, version: 1, signer: OWN } };
  out.walk = {
    shown: writeKey(F, ops),
    not_shown: writeKey('01JF00000000000000000000NO', ops),
    cycle: writeKey('01JF0000000000000000000A01', {
      '01JF0000000000000000000A01': { id: '01JF0000000000000000000A01', name: 'a', parent_ref: '01JF0000000000000000000A02', signer: OWN },
      '01JF0000000000000000000A02': { id: '01JF0000000000000000000A02', name: 'b', parent_ref: '01JF0000000000000000000A01', signer: OWN },
    }),
    own_unreadable: writeKey(F, { [F]: { id: F, parent_ref: null, _undecryptable: true, signer: OWN } }),
    personal_key_not_here: writeKey(F, { [F]: { id: F, name: 'Mine', parent_ref: null, personal: true,
                                                dekId: '01JD00000000000000000000PX', signer: OWN } }),
  };
  // ... and what else resolveWriteDekId may throw.
  const resolve = context.resolveWriteDekId;
  const throwing = make => {
    context.resolveWriteDekId = page(`(() => () => { throw ${make}; })()`);
    try {
      return writeKey(F, ops);
    } finally {
      context.resolveWriteDekId = resolve;
    }
  };
  out.thrown = {
    team_log_refused: throwing("teamLogRefusedError(\"this browser does not hold the folder's current key\")"),
    key_from_future: throwing("Object.assign(new Error('from the future'), { folderKeyFromFuture: true })"),
    folder_key_unknown: throwing("Object.assign(new Error('Parent folder is unavailable.'), { folderKeyUnknown: true })"),
    other_error: throwing("new Error('the core refused its input')"),
    page_fault: throwing("new ReferenceError('aNameThePageDoesNotDefine is not defined')"),
    // Not an Error object at all: nothing says the key is unknown.
    not_an_error: throwing("'the core refused its input'"),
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


def test_the_trial_decrypt_throws_a_fault_of_the_page():
    trial = _outcome()["trial"]
    assert trial["opens"] == {"value": True}, trial
    # The copy's own failures: "does not open".
    for case in ("key_not_held", "other_key", "too_short", "bad_frame"):
        assert trial[case] == {"value": False}, (case, trial)
    # A fault of the page (a ReferenceError: a name it does not define) is
    # thrown, never taken for a copy that does not open; with `whole` (the
    # base and the server's copy) and without it (the change itself).
    assert trial["page_fault"].get("thrown") == "ReferenceError", trial
    assert trial["page_fault_part"].get("thrown") == "ReferenceError", trial


# The class of error each copy makes openWebCopy throw.
COPY_CAUSED = {
    "node_not_json": "SyntaxError",
    "item_not_json": "SyntaxError",
    "node_short_frame": "RangeError",
    "item_short_frame": "RangeError",
}


def test_a_copy_sealed_with_the_right_key_that_holds_no_copy_does_not_open():
    """int7-fix review 1 B1: a SyntaxError and a RangeError are the copy's.

    A copy sealed with a key the page holds, whose plaintext is not JSON or
    is shorter than its padding frame, is data a write member (or the server,
    where AEAD does not bind the field) can seal: it must give "does not open"
    (the conflict stays), with and without `whole`, never fail the pull it
    runs in on every try.
    """
    copy_caused = _outcome()["copy_caused"]
    for name, cls in COPY_CAUSED.items():
        for how in ("whole", "part"):
            got = copy_caused[name][how]
            # The case is the class it names (openWebCopy throws the page's)...
            assert got["cause"] == {"thrown": cls, "page_realm": True}, (name, how, got)
            # ... and the trial takes it for a copy that does not open.
            assert got["trial"] == {"value": False}, (name, how, got)


def test_the_write_key_is_none_only_when_the_page_cannot_tell_it():
    result = _outcome()
    walk, thrown = result["walk"], result["thrown"]
    assert walk["shown"] == {"value": "01JD00000000000000000000K1"}, walk
    # A folder it does not show, its own it cannot read, a personal folder's
    # key not here, a walk that does not end: the page cannot tell the key.
    for case in ("not_shown", "cycle", "own_unreadable", "personal_key_not_here"):
        assert walk[case] == {"value": None}, (case, walk)
    for case in ("team_log_refused", "key_from_future", "folder_key_unknown"):
        assert thrown[case] == {"value": None}, (case, thrown)
    # Anything else is thrown, as at push.
    assert thrown["other_error"] == {"thrown": "Error", "message": "the core refused its input"}, thrown
    assert thrown["page_fault"].get("thrown") == "ReferenceError", thrown
    assert thrown["not_an_error"].get("thrown") == "String", thrown
