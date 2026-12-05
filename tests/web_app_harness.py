"""Runs all of app.js in node with libsodium and the shared core loaded."""

from __future__ import annotations

from tests.test_review_web import ROOT, VENDOR, pytestmark  # noqa: F401

APP_JS = ROOT / "web" / "static" / "js" / "app.js"

HARNESS = r"""
const assert = require('assert');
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
context.window = context; context.self = context; context.globalThis = context;
vm.createContext(context);
for (const path of process.argv.slice(1, 4)) vm.runInContext(fs.readFileSync(path, 'utf8'), context);
(async () => {
  await context.sodium.ready;
  vm.runInContext(fs.readFileSync(require('path').join(require('path').dirname(process.argv[1]), 'sezam-sync-core.js'), 'utf8'), context);
  await context.SezamSyncCore.ready;
  const result = await vm.runInContext(process.argv[4], context);
  process.stdout.write(JSON.stringify(result));
})().catch((error) => { console.error(error); process.exit(1); });
"""
