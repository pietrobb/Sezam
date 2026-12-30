"""One browser tab of the unmodified web client, kept open across many steps.

The page (web/static/js/app.js in node, see tests/web_browser.py) stays loaded
while Python sends it what the user does, one JSON line per step, and reads
back what the page then shows. Closing the tab keeps its IndexedDB, so a new
tab on it is the same browser after a reload.
"""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path

from tests.test_review_web import ROOT, VENDOR
from tests.web_browser import BROWSER_ACTIONS, BROWSER_PRELUDE
from tests.node_support import node_cmd

APP_JS = ROOT / "web" / "static" / "js" / "app.js"
MARK = "@@TAB@@"
PAUSED = "@@PAUSED@@"

TAB = BROWSER_PRELUDE + BROWSER_ACTIONS + r"""
const rejections = [];
process.on('unhandledRejection', err => rejections.push(String(err && err.message || err)));
const page = name => vm.runInContext(name, context);
const PAUSED = '@@PAUSED@@';
let releasePaused = null;
// What the page handed the browser to download (a Blob behind an object URL).
const downloads = [];
context.URL = class extends URL {
  static createObjectURL(blob) { downloads.push(blob); return `blob:sezam/${downloads.length}`; }
  static revokeObjectURL() {}
};

// What the state machine's web device does, on top of the actions above.
const tabActions = {
  async login_anchor_write_failure(step) {
    const original = page('idbKeysRequest');
    context.idbKeysRequest = (mode, operation) => original(mode, store => operation(new Proxy(store, {
      get(target, prop) {
        if (prop === 'put') return value => {
          if (value.id.startsWith('confirmed_team_genesis:')) throw new Error('injected anchor disk full');
          return target.put(value);
        };
        return target[prop];
      },
    })));
    try { return await actions.login(step); }
    finally { context.idbKeysRequest = original; }
  },
  async login_backup(step) {
    const bytes = Uint8Array.from(Buffer.from(step.backup, 'hex'));
    const original = document.getElementById;
    const fileInput = { files: [{ arrayBuffer: async () => bytes.buffer }] };
    document.getElementById = id => id === 'sezam-key-import' ? fileInput : original(id);
    try { return await actions.login(step); }
    finally { document.getElementById = original; }
  },
  // The invitation page: a new account, then its wait for the admin's
  // approval (WebTab.register approves meanwhile).
  async register(step) {
    page('state').invitation = { token: step.invitation, fragment: step.genesis ? `#g=${step.genesis}` : '' };
    document.getElementById('onboard-username').value = step.username;
    for (const id of ['onboard-password', 'onboard-confirm']) document.getElementById(id).value = step.password;
    document.getElementById('onboard-status').parentNode = document.body;
    await page('handleOnboarding')({ preventDefault() {} });
    return document.getElementById('onboard-error');
  },
  // The first account of an empty server, made on the page.
  async first_setup(step) {
    document.getElementById('bootstrap-username').value = step.username;
    for (const id of ['bootstrap-password', 'bootstrap-confirm']) document.getElementById(id).value = step.password;
    await page('handleBootstrap')({ preventDefault() {} });
    return document.getElementById('bootstrap-error');
  },
  // A new tab opens on the browser profile of the last one.
  async load_idb(step) {
    for (const [name, rows] of Object.entries(step.idb || {})) {
      for (const row of rows) stores[name].set(row[keyPaths[name]], unpack(row.__json));
    }
    return null;
  },
  // The entry/folder modal opened the way the UI opens it (new, or on an
  // existing object), the user's changes, then Save. `parent` is a folder
  // id or 'ROOT'; leaving it out keeps the object where it is.
  async save_object(step) {
    const state = page('state');
    const existing = step.id
      ? (step.mode === 'folder' ? state.nodes[step.id] : state.entries[step.id]) : null;
    if (step.id && !existing) return `no ${step.mode} ${step.id} in the page`;
    page(step.mode === 'folder' ? 'openFolderModal' : 'openEntryModal')(existing || undefined);
    // The pull that was on its way ends while the user types.
    if (step.pull_while_open) await page('pullAndBuildTree')();
    document.getElementById('modal-name').value = step.name ?? existing.name;
    if (step.parent !== undefined) {
      document.getElementById('modal-parent').value = step.parent === 'ROOT' ? state.rootNodeId : step.parent;
    }
    const fields = step.fields || (existing && existing.fields) || [];
    fieldRows = fields.map(f => ({
      querySelector: cls => ({
        '.field-key-input': { value: f.key },
        '.field-value-input': { value: f.value },
        '.field-sensitive-input': { checked: f.sensitive !== false },
      })[cls],
    }));
    try {
      // `taps`: Save again in the same form, which stayed open.
      for (let taps = step.taps || 1; taps; taps--) await page('handleModalSave')({ preventDefault() {} });
    } finally {
      fieldRows = [];
    }
    return document.getElementById('modal-error');
  },
  async delete_entry(step) {
    const entry = page('state').entries[step.id];
    if (!entry) return `no entry ${step.id} in the page`;
    page('openDeleteModal')(entry);
    const before = alerts.length;
    await page('handleDeleteConfirm')();
    return alerts.length > before ? alerts.slice(before).join('; ') : null;
  },
  // What the page does on its own (the periodic pull, a reload of the tree).
  async refresh() {
    try { await page('pullAndBuildTree')(); return null; } catch (err) { return err.message || String(err); }
  },
  // What the page keeps to bring home after a re-key (noteWebStrays): the ids.
  async strays_noted() {
    const noted = await page('loadWebStrays')(await page('ensureSodium')());
    return Object.keys(noted).sort().join(',') || null;
  },
  // The periodic pull in pages: before its first continuation page it
  // waits until Python sends {action: 'release'} (WebTab.refresh_between_pages).
  async refresh_between_pages() {
    const inner = context.fetch;
    let armed = true;
    context.fetch = async (url, options = {}) => {
      if (armed && url.includes('/api/sync?') && url.includes('cursor=')) {
        armed = false;
        await new Promise(resolve => { releasePaused = resolve; process.stdout.write(PAUSED + '\n'); });
      }
      return inner(url, options);
    };
    try {
      const error = await tabActions.refresh();
      return armed ? 'the pull had a single page' : error;
    } finally {
      context.fetch = inner;
    }
  },
  // The periodic token refresh (startJwtRefreshTimer).
  async refresh_token() {
    const outcome = await page('refreshJWT')();
    return outcome === true ? null : `refresh: ${outcome}`;
  },
  // The conflict banner: Retry, and Use the server's version.
  async retry() {
    try { await page('retryAllWebDirtyObjects')(); return null; } catch (err) { return err.message || String(err); }
  },
  async use_server() {
    const ids = Object.keys(page('state').syncConflicts || {});
    try { await page('discardWebConflictedChanges')(ids); return null; } catch (err) { return err.message || String(err); }
  },
  // ... and Keep my changes (N4): the banner's button, clicked (it asks the
  // user first: step.confirm answers). The click starts the keep without
  // waiting for it; the step waits for what it started.
  async keep_mine() {
    // Review 7 note: only a button of the banner shown now (each render makes
    // its Retry first), never one an older banner made.
    const shown = created.slice(created.map(el => el.textContent).lastIndexOf('sync.retry'));
    // (A banner with no conflict, or none at all, offers no Keep.)
    const button = Object.keys(page('state').syncConflicts || {}).length
      ? shown.filter(el => el.textContent === 'sync.keep_mine').pop() : null;
    if (!button) return 'no Keep my changes button';
    const keep = page('keepWebConflictedChanges');
    let started = null;
    context.keepWebConflictedChanges = (...args) => (started = keep(...args));
    try {
      for (const listener of button.listeners.click || []) await listener({ preventDefault() {} });
      if (started) await started;
      return null;
    } catch (err) {
      return err.message || String(err);
    } finally {
      context.keepWebConflictedChanges = keep;
    }
  },
  // The set-aside banner after a password change elsewhere: the previous
  // password, then Restore (it also retries the queue).
  async restore_set_aside(step) {
    const before = alerts.length;
    try {
      const _sodium = await page('ensureSodium')();
      await page('restoreAllSetAsideWebChanges')(step.password, _sodium);
      await page('renderSetAsideWebChanges')();
      await page('retryAllWebDirtyObjects')();
    } catch (err) {
      return err.message || String(err);
    }
    return alerts.length > before ? alerts.slice(before).join('; ') : null;
  },
  // What the page's set-aside records hold (read only, for the state
  // machine): each change record with the ids of the objects in it, opened
  // with the first of `passwords` that opens it (records[id] = {password,
  // objects}), or {password: null} when none does. Records are listed only
  // for a signed-in page (listSetAsideRecords names them by its user):
  // signed out, `readable` is false.
  async read_set_aside(step) {
    const state = page('state');
    if (!state.userId) { stepData = { readable: false, records: {} }; return null; }
    const _sodium = await page('ensureSodium')();
    const records = {};
    for (const id of (await page('listSetAsideRecords')()).changes) {
      records[id] = { password: null, objects: [] };
      for (const password of step.passwords || []) {
        try {
          const { oldKek, objects } = await page('openSetAsideWebChanges')(id, password, _sodium);
          _sodium.memzero(oldKek);
          records[id] = { password, objects: Object.values(objects).map(o => o.id) };
          break;
        } catch {
          // Not this password.
        }
      }
    }
    stepData = { readable: true, records };
    return null;
  },
  // Settings → change the account password.
  async change_password(step) {
    page('openPasswordChangeModal')();
    for (const [id, value] of [['current', step.password], ['new', step.new_password],
        ['confirm', step.confirm_password ?? step.new_password]]) {
      document.getElementById(`password-change-${id}`).value = value;
    }
    const original = page('idbKeysRequest');
    // store_full: this browser can write nothing any more.
    if (step.store_full) context.idbKeysRequest = (mode, operation) => mode === 'readonly'
      ? original(mode, operation) : Promise.reject(new Error('injected: disk full'));
    try { await page('handlePasswordChange')({ preventDefault() {} }); }
    finally { context.idbKeysRequest = original; }
    return document.getElementById('password-change-error');
  },
  async founder(step) {
    if (step.open) await page('openTeamTrustModal')();
    if (step.cancel) page('closeTeamTrustModal')();
    if (step.fingerprint !== undefined) {
      document.getElementById('team-founder-fingerprint').value = step.fingerprint;
      for (const [id, value] of [['team-publish-password', step.password],
          ['team-publish-new-password', step.new_password],
          ['team-publish-confirm-password', step.confirm_password ?? step.new_password]]) {
        const input = document.getElementById(id);
        if (input) input.value = value || '';
      }
      await page('handleConfirmTeamFounder')({ preventDefault() {} });
    }
    return document.getElementById('team-trust-error');
  },
  // Team trust's "Forget the pinned team log": the typed genesis and the
  // account password (INV-8), then the risk confirmation answered with step.confirm.
  async forget_pin(step) {
    document.getElementById('team-forget-genesis').value = step.typed;
    const password = document.getElementById('team-forget-password');
    if (password) password.value = step.password ?? '';
    await page('handleForgetTeamPin')({ preventDefault() {} });
    return document.getElementById('team-trust-error');
  },
  // Team trust's "Follow the server's team log" (review 2 of d14-tl): the
  // fingerprint of the admin at the server's head, as the user typed it.
  async follow_server(step) {
    await page('openTeamTrustModal')();
    const shown = {
      offered: !document.getElementById('team-follow-server').classList.contains('hidden'),
      admins: document.getElementById('team-follow-server-admins').textContent,
    };
    document.getElementById('team-follow-server-fingerprint').value = step.fingerprint;
    await page('handleFollowServerTeamLog')({ preventDefault() {} });
    stepData = shown;
    return document.getElementById('team-trust-error');
  },
  // The admin list's Revoke, confirmed: the member is revoked and their
  // folders re-keyed (confirmRevokeUser).
  async revoke(step) {
    const before = alerts.length;
    await page('confirmRevokeUser')(step.user_id);
    return alerts.length > before ? alerts.slice(before).join('; ') : null;
  },
  // The same Revoke, with a full pull (a sign-in's, or one after a restore)
  // ending while the re-key is built: after the new key's object, before the
  // old key goes into the archive. The re-key holds no sync lock.
  async revoke_with_full_pull_during_rekey(step) {
    const build = context.buildSignedSyncObject;
    let armed = true;
    context.buildSignedSyncObject = async (...args) => {
      const out = await build(...args);
      if (armed && args[1]?.object_type === 'dek') {
        armed = false;
        page('state').syncObjects = null;
        await page('pullAndBuildTree')();
      }
      return out;
    };
    try {
      return await tabActions.revoke(step);
    } finally {
      context.buildSignedSyncObject = build;
    }
  },
  // The key-change dialog of a periodic pull (with a username: of a sign-in),
  // answered "accept" (the user checked the member's new fingerprint with them).
  async accept_key_change(step) {
    const shown = [];
    const dialog = context.showMITMWarning;
    context.showMITMWarning = (...args) => { shown.push(args); };
    try {
      await (step.username ? actions.login(step) : page('pullAndBuildTree')());
    } catch (err) { /* the dialog's error */ } finally {
      context.showMITMWarning = dialog;
    }
    for (const [, userId, signingPk, encryptionPk] of shown) {
      await page('acceptChangedKey')(userId, signingPk, encryptionPk);
    }
    return shown.length ? null : 'no key change to accept';
  },
  async view() { return null; },
  // A second window of the same browser has the same storage: WebTab.share_storage.
  async dump_idb() { stepData = idbDump(); return null; },
  async set_idb(step) {
    for (const rows of Object.values(stores)) rows.clear();
    return tabActions.load_idb(step);
  },
  // The items the user finds in the tree of folders.
  async tree() {
    const under = folder => [...folder.entries, ...folder.children.flatMap(under)];
    stepData = page('state').tree.flatMap(under).map(entry => entry.id);
    return null;
  },
  // The Edit button beside the item shown: the name its form opens with.
  async edit_button() {
    page('setupEventListeners')();
    document.getElementById('edit-entry-btn').listeners.click.pop()();
    stepData = document.getElementById('modal-name').value;
    page('closeEntryModal')();
    return null;
  },
  // The banner's Export: the file with the unsent changes (step downloads).
  async export_unsent() {
    await page('exportWebDirtyObjects')(Object.values(page('state').outbox));
    return null;
  },
  // Settings → import unsent changes, with the file the page downloaded.
  async import_unsent(step) {
    const text = step.text;
    await page('handleImportUnsentFile')({ target: { value: '', files: [{ size: text.length, text: async () => text }] } });
    const out = document.getElementById('import-unsent-result').textContent;
    return out.startsWith('sync.import_unsent_done') && !step.say ? null : out;
  },
  // The key buffers the page holds now; keys_left later names those the page
  // let go of without wiping them (still in memory, unreferenced by it).
  async keys_mark() {
    const state = page('state');
    context.__markedKeys = [...Object.entries(state.deks || {}), ...Object.entries(state.supersededDeks || {})];
    return null;
  },
  async keys_left() {
    const state = page('state');
    const held = new Set([...Object.values(state.deks || {}), ...Object.values(state.supersededDeks || {})]);
    const left = (context.__markedKeys || [])
      .filter(([, key]) => !held.has(key) && key.some(b => b !== 0)).map(([id]) => id);
    return left.length ? `not wiped: ${left.join(', ')}` : null;
  },
  async select_entry(step) {
    page('renderEntry')(page('state').entries[step.id]);
    return null;
  },
  // Sign in, lock while that login's first (full) pull waits for the
  // server, and sign in again before the answer comes.
  async lock_and_login_during_pull(step) {
    const inner = context.fetch;
    let release, held;
    const gate = new Promise(resolve => { release = resolve; });
    const reached = new Promise(resolve => { held = resolve; });
    let armed = true;
    context.fetch = async (url, options = {}) => {
      if (armed && (options.method || 'GET') === 'GET' && url.includes('/api/sync?')) {
        armed = false;
        held();
        await gate;
      }
      return inner(url, options);
    };
    try {
      page('handleLock')();
      const first = actions.login(step);
      await reached;
      page('handleLock')();
      const second = actions.login(step);
      release();
      await first;
      return await second;
    } finally {
      context.fetch = inner;
    }
  },
};

async function setAside() {
  const state = page('state');
  if (!state.userId || !state.kek) return [];
  return (await page('listSetAsideRecords')()).changes;
}

function pageView() {
  return vm.runInContext(`({
    token: !!state.token, userId: state.userId, keyEpoch: state.keyEpoch,
    unlocked: !!state.kek, rootNodeId: state.rootNodeId || null, teamLogRefused: !!state.teamLogRefusal,
    teamLogCause: state.teamLogRefusal?.teamLogCause || null,
    teamLogPins: [state.confirmedTeamGenesis || null, state.syncCheckpoint?.team_log?.genesis_hash || null,
      state.keypair?.confirmedGenesis || null],
    nodes: (state.allNodes || []).map(n => ({
      id: n.id, name: n.name, parent_ref: n.parent_ref || null,
      personal: !!n.personal, undecryptable: !!n._undecryptable, owner_id: n.owner_id || null,
    })),
    entries: (state.allEntries || []).map(e => ({
      id: e.id, name: e.name, parent_ref: e.parent_ref || null, undecryptable: !!e._undecryptable,
      password: ((e.fields || []).find(f => f.key === 'password') || {}).value ?? null,
    })),
    noTeamLog: state.noTeamLog || [],
    heldForRetiredKey: Object.keys(state.heldForRetiredKey || {}),
    dirty: Object.keys(state.outbox || {}),
    conflicts: Object.keys(state.syncConflicts || {}),
    // The server's copy each unsent item was made on, opened: what its delete carries (package 3.2).
    madeOn: Object.fromEntries(Object.values(state.outbox || {}).filter(o => o.object_type === 'entry').map(o => {
      const copy = webChangeBaseCopy(o, [state.syncConflicts?.[o.id]?.base_object,
        (state.syncObjects || state.fullPullHeld)?.[o.id], state.refusedCopies?.[o.id]?.copy]);
      const text = copy && openWebCopyOrNull(copy, { ...state.supersededDeks, ...state.deks }, state.sodium);
      return [o.id, text ? { name: text.name, parent_ref: copy.parent_ref || null } : null];
    })),
    selectedPassword: ((state.selectedEntry?.fields || []).find(f => f.key === 'password') || {}).value ?? null,
    detailFields: document.getElementById('entry-fields').innerHTML,
  })`, context);
}

const reply = (obj, done) => process.stdout.write('@@TAB@@' + JSON.stringify(obj) + '\n', done);
const idbDump = () => Object.fromEntries(Object.entries(stores).map(([name, rows]) => [
  name, [...rows.entries()].map(([key, value]) => ({ [keyPaths[name]]: key, __json: pack(value) })),
]));

// step.one_per_request: a request holds one object, so what goes together
// goes in parts (/api/sync/stage), as a large change does.
let onePerRequest = false;
const core = page('SezamSyncCore');
const inCore = core.call;
core.call = (op, args) => onePerRequest && op === 'split_for_push' ? args.sizes.map(() => 1) : inCore(op, args);

let sessionPassword = null;
// What a read-only action hands back besides the view (read_set_aside).
let stepData = null;
// The page does not wait for its audit note of an action: the step does, so the
// note's request always belongs to the step that made it.
const notes = [];
const noted = context.logFieldAccess;
context.logFieldAccess = (...args) => { notes.push(noted(...args)); };
async function runCommand(step) {
  await context.sodium.ready;
  await context.SezamSyncCore.ready;
  if (step.action === 'close') {
    // On a Linux pipe a write past 64 KiB finishes later: exit only once it is out.
    reply({ idb: idbDump() }, () => process.exit(0));
    return new Promise(() => {});
  }
  const alertsAt = alerts.length;
  const callsAt = calls.length;
  const confirmsAt = confirms.length;
  const downloadsAt = downloads.length;
  const createdAt = created.length;
  const failure = step.fail ? { ...step.fail } : null;
  stepData = null;
  failNext = failure;
  keepBodies = !!step.bodies;
  onePerRequest = !!step.one_per_request;
  dieAt = step.die_at ?? null;
  onDeath = () => reply({ died: true, calls: calls.slice(callsAt), idb: idbDump() }, () => process.exit(0));
  confirmAnswer = !!step.confirm;
  // The password dialog (R11-P0-4): a confirming user types the account's
  // password, the one this step signs in with or the last sign-in's.
  if (step.action === 'login' && step.password) sessionPassword = step.password;
  // cancel_password: confirmed, then the password dialog cancelled.
  passwordAnswer = !step.confirm || step.cancel_password ? null
    : step.lock_in_dialog ? LOCK_IN_DIALOG : step.takeover_password ?? sessionPassword;
  oldPasswordAnswer = step.old_password ?? null;
  let error;
  let timer;
  try {
    const action = actions[step.action] || tabActions[step.action];
    const out = await Promise.race([
      (async () => { try { return await action(step); } finally { await Promise.all(notes.splice(0)); } })(),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('step never settled')), 60000); }),
    ]);
    error = out && out.classList ? (out.classList.contains('hidden') ? null : out.textContent) : (out || null);
  } catch (err) {
    error = `threw: ${err && err.stack || err}`;
  } finally {
    clearTimeout(timer);
  }
  failNext = null;
  dieAt = null;
  confirmAnswer = false;
  passwordAnswer = null;
  oldPasswordAnswer = null;
  const view = pageView();
  view.set_aside = await setAside();
  view.loginError = document.getElementById('login-error').textContent;
  reply({
    error, view, alerts: alerts.slice(alertsAt), calls: calls.slice(callsAt),
    confirms: confirms.slice(confirmsAt), shares,
    downloads: await Promise.all(downloads.slice(downloadsAt).map(blob => blob.text())),
    // The banner's Retry button was shown during the step.
    retry_offered: created.slice(createdAt).some(el => el.textContent === 'sync.retry'),
    // ... and what the banner says beside it.
    banner: created[created.map(el => el.textContent).lastIndexOf('sync.retry') - 1]?.textContent ?? null,
    // ... and its Keep my changes button (N4).
    keep_offered: created.slice(createdAt).some(el => el.textContent === 'sync.keep_mine'),
    failure: failure ? { fired: !!failure.fired, reply: failure.reply ?? null } : null,
    rejections: rejections.splice(0),
    data: stepData,
  });
}

let queue = Promise.resolve();
require('readline').createInterface({ input: process.stdin })
  .on('line', line => {
    const step = JSON.parse(line);
    // Not queued: the step in progress waits for it.
    if (step.action === 'release') { releasePaused(); return; }
    queue = queue.then(() => runCommand(step));
  })
  .on('close', () => queue.then(() => process.exit(0)));
"""


class WebTab:
    """A browser tab on ``origin``; ``idb`` is the profile a previous tab left."""

    def __init__(self, origin: str, log: Path, idb: dict | None = None):
        self._log_path = log
        self._log = open(log, "a", encoding="utf-8")
        payload = base64.b64encode(json.dumps({"origin": origin}).encode()).decode()
        self.proc = subprocess.Popen(
            [node_cmd(), "-e", TAB, str(VENDOR / "libsodium-sumo.min.js"),
             str(VENDOR / "libsodium-wrappers.min.js"), str(APP_JS), payload],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self._log,
            text=True, encoding="utf-8",
        )
        if idb:
            self.do("load_idb", idb=idb)

    def do(self, action: str, **step) -> dict:
        """One user step; returns {error, view, alerts, calls, failure, rejections}."""
        self._send({"action": action, **step})
        return self._reply(action)

    def register(self, approve, **step) -> dict:
        """The invitation page; ``approve()`` runs while it waits for the admin."""
        self._send({"action": "register", **step})
        approve()
        return self._reply("register")

    def refresh_between_pages(self, between) -> dict:
        """The periodic pull; ``between()`` runs before its first continuation page."""
        self._send({"action": "refresh_between_pages"})
        out = self._reply("refresh_between_pages", paused=True)
        if out is not None:  # one page only: nothing waited
            return out
        between()
        self._send({"action": "release"})
        return self._reply("refresh_between_pages")

    def _send(self, step: dict) -> None:
        self.proc.stdin.write(json.dumps(step) + "\n")
        self.proc.stdin.flush()

    def _reply(self, action: str, paused: bool = False) -> dict | None:
        while True:
            line = self.proc.stdout.readline()
            if not line:
                self.proc.wait(timeout=10)
                self._log.flush()
                tail = self._log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
                raise RuntimeError(f"the web tab exited ({self.proc.returncode}) during {action}:\n{tail}")
            if paused and line.startswith(PAUSED):
                return None
            if line.startswith(MARK):
                return json.loads(line[len(MARK):])

    def share_storage(self, other: "WebTab") -> None:
        """What this window stored is there for ``other``, a second window of the same browser."""
        other.do("set_idb", idb=self.do("dump_idb")["data"])

    def close(self) -> dict:
        """Close the tab; returns its IndexedDB for the next one."""
        try:
            return self.do("close")["idb"]
        finally:
            self.kill()

    def kill(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
        # A loaded Windows machine has taken over 10 s to reap a terminated node.
        self.proc.wait(timeout=60)
        self._log.close()
