"""N4 on the web: the trial decrypt takes only its own outcomes as "no".

A queued change, the copy it was made on and the server's copy are opened to
compare them (settleWebQuestions) and to send the change (webOutgoing), with
openWebCopyOrNull. Its catch gave up with null on every error
(docs/METRICS_RATCHET.json counted it as a swallowing catch): a copy sealed
under a key the page does not hold, an envelope those keys do not open, a
frame or header that is no envelope (libsodium throws a TypeError for a
ciphertext too short) is "does not open" (null), and so is a copy sealed with
the right key whose plaintext is not JSON (a SyntaxError) or shorter than its
frame (a RangeError): a write member can seal those, and a pull that failed on
them would fail on every try. A ReferenceError (a name the page does not
define) is the one class a copy's data cannot cause: it is thrown, not taken
for a copy that does not open (the question stayed and nothing said why).

The page's own functions, real crypto (app.js loaded whole, as
tests/test_r13_web_rebase_over_rekey_rules.py). The second trial of the old
rebase (webRebaseWriteKey, which key a write takes now) went with it in
package 3.2: the sender gives the key right before the request and names the
change that has to wait for it, with no catch.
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

  // openWebCopyOrNull (`whole`: every key of the content, as openOwnWebText calls it).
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
  // ... and without `whole`.
  out.trial.page_fault_part = opens(sealed, keys, false);
  context.buildAAD = buildAAD;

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
