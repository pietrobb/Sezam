"""Two windows of one browser share one record of unsent changes: no order of steps loses a text.

Each story in ``test_web_two_windows_same_item.py`` and ``test_review3_page.py`` was found by hand.
Here a random player takes the steps a person can take in window A or in window B (type, delete,
Sync, Retry, Keep my changes, Use the server's version, close and open again, bring set-aside work
back), with the network gone at some of them, or with a step of the other window in the middle,
while a colleague types in the same items. After each step it asks two things:

* Is every text that somebody saved on the server, in the queue, in an open question, set aside, or
  in a file the page gave? Or was a later text typed over it by somebody who saw it?
* Does the window show its own unsent text, or else the server's text it holds? (If not, the next
  text typed there goes over one that nobody saw.)

The first letter of a text says who typed it: A2 is the second change of its item, typed in A.
A run is named by its seed, and a red one prints its steps. More runs: SEZAM_WINDOWS_ROUNDS=20.
Not played: opening a file with unsent changes, moves, folders, more than one step in the middle.
"""

from __future__ import annotations

import base64
import json
import os
import random

import pytest

from tests import web_tab
from tests.key_changes import change_keys
from tests.test_integration_client_server import (  # noqa: F401
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    server,
)
from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_unsent_until_pulled import ANSWER_LOST, NO_PULL, REQUEST_LOST, Alone, _fields
from tests.web_tab import WebTab

ROUNDS = int(os.environ.get("SEZAM_WINDOWS_ROUNDS", "1"))
# Played in every suite, by "with a new password": the runs that see the two losses of the recheck (the text typed on
# after the other window sent the first one; set-aside work brought back beside what the other window typed).
SEES = {False: (23,), True: (9, 33)}

# What becomes of a step's requests: sent and read back; not sent; taken, but the answer or the pull after it is lost.
HOW = {"online": {}, "lost": {"fail": REQUEST_LOST}, "unanswered": {"fail": ANSWER_LOST}, "unread": {"fail": NO_PULL}}

WINDOW = web_tab.TAB.replace("const later = fn => setTimeout(fn, 0);", "const later = fn => setImmediate(fn);") + r"""
// Every window of the browser has the same storage, a file a record.
class OnDisk {
  constructor(path) { this.path = path; fs.mkdirSync(path, { recursive: true }); }
  at(key) { return `${this.path}/${encodeURIComponent(key)}`; }
  has(key) { return fs.existsSync(this.at(key)); }
  get(key) { return unpack(fs.readFileSync(this.at(key), 'utf8')); }
  set(key, value) { fs.writeFileSync(this.at(key), pack(value)); }
  delete(key) { fs.rmSync(this.at(key), { force: true }); }
  keys() { return fs.readdirSync(this.path).map(decodeURIComponent); }
  entries() { return this.keys().map(key => [key, this.get(key)]); }
  get size() { return this.keys().length; }
}
for (const name of Object.keys(stores)) stores[name] = new OnDisk(`${PROFILE}/${name}`);
// It gives a row made before the first release its base; here it would hide a row that has none.
// (The clean start takes it out of the page.)
if (context.withLegacyWebBase) context.withLegacyWebBase = row => row;
// Every item here is one that Alice may write too.
const openForm = page('openEntryModal');
context.openEntryModal = (...args) => { openForm(...args); document.getElementById('modal-shared').checked = true; };
const passwordIn = entry => (entry?.fields || []).find(f => f.key === 'password')?.value ?? 'UNREADABLE';
const aside = {};
// The texts of `rows`, opened as the page opens what it typed itself.
async function readAll(rows) {
  const state = page('state');
  const kept = await page('webKeptKeysFor')(rows.filter(row => row?.payload), state.sodium);
  return rows.map(row => !row?.payload || row.is_deleted ? (row?.is_deleted ? 'deleted' : null)
    : passwordIn(page('openOwnWebText')(row, { ...state.supersededDeks, ...state.deks }, kept, state.sodium)?.whole.data));
}
// The same password and salt give the same key: worked out once.
const derived = {}, Slow = context.Worker;
context.Worker = class extends Slow {
  postMessage(asked) {
    const id = JSON.stringify([Buffer.from(asked.password).toString('hex'), Buffer.from(asked.salt).toString('hex'), asked.params]);
    if (derived[id]) { later(() => this.onmessage({ data: { kek: Uint8Array.from(derived[id]) } })); return; }
    const answer = this.onmessage;
    this.onmessage = ({ data }) => { derived[id] = Uint8Array.from(data.kek); answer({ data }); };
    super.postMessage(asked);
  }
};
Object.assign(tabActions, {
  // Every place a text of the items `ids` can be in: the storage, this window, the server's `rows`.
  async texts(step) {
    const state = page('state');
    if (!state.kek) return null;  // locked
    // Null: this window is from before a new password, the record is not.
    const stored = await page('loadWebDirtyState')(await page('ensureSodium')()).catch(() => null);
    const left = (await page('listSetAsideRecords')()).changes;
    for (const id of left) {
      for (const password of aside[id] ? [] : step.passwords) {
        try {
          const objects = Object.values((await page('openSetAsideWebChanges')(id, password, state.sodium)).objects);
          aside[id] = (await readAll(objects)).map((text, at) => [objects[at].id, text]);
          break;
        } catch (err) { /* another password's */ }
      }
    }
    const rows = step.ids.flatMap(id => [step.rows.find(one => one.id === id), stored?.objects[id],
      stored?.conflicts[id]?.local_object, stored?.conflicts[id]?.server_object, state.outbox[id],
      state.syncConflicts[id]?.local_object, state.syncConflicts[id]?.server_object, (state.syncObjects || state.fullPullHeld)?.[id]]);
    const all = await readAll(rows);
    stepData = {};
    step.ids.forEach((id, at) => {
      const [server, queued, askedMine, askedTheirs, mine, asksMine, asksTheirs, held] = all.slice(8 * at);
      stepData[id] = {
        server, queued, mine, held, old: !stored, asked: stored?.conflicts[id] ? [askedMine, askedTheirs] : null,
        asks: state.syncConflicts[id] ? [asksMine, asksTheirs] : null,
        aside: left.flatMap(record => aside[record] || []).filter(([one]) => one === id).map(([, text]) => text),
        shown: state.entries[id] ? passwordIn(state.entries[id]) : 'deleted', ended: Boolean((state.outboxEnded || {})[id]),
      };
    });
    return null;
  },
  async read_file(step) {
    const { objects } = JSON.parse(step.text);
    stepData = (await readAll(objects)).map((text, at) => [objects[at].id, text]);
    return null;
  },
  // The banner's Use the server's version: the file first.
  async take_theirs() {
    if (!Object.keys(page('state').syncConflicts || {}).length) return 'no question';
    page('renderWebSyncConflicts')();
    const at = alerts.length;
    const drop = page('discardWebConflictedChanges');
    const dropped = new Promise(resolve => { context.discardWebConflictedChanges = (...args) => drop(...args).finally(resolve); });
    created.filter(el => el.textContent === 'sync.use_server').pop().listeners.click[0]();
    await dropped;
    context.discardWebConflictedChanges = drop;
    await new Promise(resolve => setImmediate(resolve));
    return alerts.slice(at).join('; ') || null;
  },
  // The window is closed and opened again.
  async reopen(step) {
    page('handleLock')();
    return actions.login(step);
  },
  // Action `then`, which waits at its request number `nth` until Python sends {action: 'release'}.
  async held(step) {
    const inner = context.fetch;
    let left = step.hold.nth;
    const wait = () => new Promise(resolve => { releasePaused = resolve; process.stdout.write(PAUSED + '\n'); });
    context.fetch = async (url, options = {}) => {
      const due = url.split('?')[0].endsWith('/api/sync') && (options.method || 'GET') === step.hold.method && left-- === 0;
      if (due && step.hold.mode === 'before') await wait();
      const reply = await inner(url, options);
      if (due && step.hold.mode === 'after') await wait();
      return reply;
    };
    try { return await (actions[step.then] || tabActions[step.then])(step); }
    finally { context.fetch = inner; }
  },
});
"""


class Lost(AssertionError):
    """What a person typed is nowhere, or a window shows what is not so."""


class Window(WebTab):
    def held(self, action, hold, between, **step):
        self._send({"action": "held", "then": action, "hold": hold, **step})
        early = self._reply(action, paused=True)
        between()
        if early is None:
            self._send({"action": "release"})
        return early or self._reply(action)


class Item:
    """One item, and which text was typed over which one: ``over[text]``."""

    def __init__(self, item):
        self.id, self.over, self.saved, self.files, self.typed = item, {}, {"v1"}, set(), 0

    def went_over(self, text, seen):
        self.over.setdefault(text, set()).update({seen} - {text, None})

    def save(self, text, seen):
        self.went_over(text, seen)
        self.saved.add(text)

    def reached_from(self, texts):
        """Those texts and every one they were typed over by somebody who saw it."""
        found, todo = set(), [text for text in texts if text]
        while todo:
            text = todo.pop()
            if text not in found:
                found.add(text)
                todo += self.over.get(text, ())
        return found


class Browser(Alone):
    """Windows A and B of one browser, and Alice, who writes in the same folder."""

    def __init__(self, url, db, tmp_path):
        self.passwords = [PASSWORD]
        super().__init__(url, db, tmp_path)
        alice, self.alice = _logged_member(url, tmp_path, self.laptop, "alice", keep=True)
        _share_with_logged_member(url, self.laptop, alice, self.folder, "write")
        self.hers = _client(self.alice, url)
        self.windows = {name: self.window(name) for name in "AB"}
        self.made = 0

    def open(self, *_args, **_step):
        return None  # Alone's own tab: the windows come later

    def window(self, name):
        tab = Window(self.url, self.tmp / f"{name}.log")
        self.tabs.append(tab)
        assert tab.do("login", username="admin", password=self.passwords[-1])["error"] is None
        return tab

    def close(self):
        super().close()
        self.alice.lock()

    def begin(self, count):
        """``count`` items: both windows show them, but the last one waits unsent in A."""
        self.log, self.items, self.last = [], [], {}
        for number in range(count):
            self.made += 1
            new = number == count - 1
            made = self.windows["A"].do("save_object", mode="entry", name=f"item {self.made}", parent=self.folder,
                                        fields=_fields("v1"), **HOW["lost" if new else "online"])
            assert new or made["error"] is None, made["error"]
            self.items.append(Item(next(e["id"] for e in made["view"]["entries"] if e["name"] == f"item {self.made}")))
        assert self.windows["B"].do("refresh")["error"] is None

    def texts(self, who):
        ids = [item.id for item in self.items]
        rows = [{"id": row["id"], "object_type": "entry", "version": row["version"], "is_deleted": row["is_deleted"],
                 "payload": base64.b64encode(row["payload"]).decode()}
                for row in self.db._storage["vault_objects"] if row["id"] in ids]
        out = self.windows[who].do("texts", ids=ids, rows=rows, passwords=self.passwords[:-1][::-1])
        assert out["error"] is None, out["error"]
        if out["data"] is None:  # locked, as a new password on another device does it
            assert self.windows[who].do("reopen", username="admin", password=self.passwords[-1])["error"] is None
            return self.texts(who)
        self.last[who] = out["data"]
        if out["data"][ids[0]]["old"]:  # what is stored, the other window can read
            other = self.texts("B" if who == "A" else "A")
            return {id_: {**at, **{k: other[id_][k] for k in ("queued", "asked", "aside")}} for id_, at in out["data"].items()}
        return out["data"]

    def step(self, who, what, at=None, how="online", hold=None, inner=None):
        """``at``: which item; ``inner``: a step of the other window while this one waits at the request ``hold``."""
        if who == "alice":
            return self.alice_types(self.items[at])
        if what == "password":
            return self.new_password()
        before = self.last.get(who) or self.texts(who)
        args = dict(HOW[how])
        item = text = None
        dropped = []
        if what in ("type", "delete"):
            item = self.items[at]
            if before[item.id]["shown"] == "deleted":
                return None
            item.typed += 1
            text = f"{who}{item.typed}" if what == "type" else "deleted"
            item.went_over(text, before[item.id]["shown"])
            args |= {"id": item.id, **({"mode": "entry", "fields": _fields(text)} if what == "type" else {})}
        elif what in ("keep", "take"):
            args["confirm"] = True
            for one in self.items:
                mine, asks = before[one.id]["mine"], before[one.id]["asks"]
                if mine and asks and what == "keep":
                    one.went_over(mine, asks[1])
                elif mine and asks:
                    dropped.append((one, mine))
                    one.files.add(mine)
        elif what == "reopen":
            args |= {"username": "admin", "password": self.passwords[-1]}
        elif what == "back":
            args["password"] = self.passwords[max(0, len(self.passwords) - 2)]
        action = {"type": "save_object", "delete": "delete_entry", "sync": "refresh", "keep": "keep_mine",
                  "take": "take_theirs", "back": "restore_set_aside"}.get(what, what)
        self.log.append([who, what, at, how, *([hold, "("] if hold else []), text and f"{text} over {before[item.id]['shown']}"])
        line = self.log[-1]
        if hold:
            out = self.windows[who].held(action, hold, lambda: self.step(*inner), **args)
            self.log.append([")"])
        else:
            out = self.windows[who].do(action, **args)
        line.append((out["error"] or "")[:160])
        now = self.texts(who)
        files = [row for file in out["downloads"] for row in self.windows[who].do("read_file", text=file)["data"]]
        if files:
            line.append(files)
        for one in self.items:
            one.files.update(text for id_, text in files if id_ == one.id)
        for one, mine in dropped:
            if (one.id, mine) not in map(tuple, files):
                raise Lost(f"{mine} was dropped and is in no file")
        if "threw:" in (out["error"] or ""):
            raise Lost(f"the page failed: {out['error']}")
        if text:
            place = now[item.id]
            if out["error"] is None or text in (place["mine"], place["queued"], place["server"]):
                item.save(text, before[item.id]["shown"])
        self.check(who, now)
        return None

    def check(self, who, now):
        for number, item in enumerate(self.items):
            at = now[item.id]
            nothing = "deleted" if at["server"] is None else None
            kept = item.reached_from([at["server"] or nothing, at["queued"], *(at["asked"] or []), *at["aside"], *item.files])
            said = f"item {number}: {at}"
            if not kept >= item.saved:
                raise Lost(f"{sorted(item.saved - kept)} is nowhere; {said}")
            if at["mine"] and at["shown"] != at["mine"]:
                raise Lost(f"{who} has {at['mine']} unsent and shows {at['shown']}; {said}")
            if not at["mine"] and not at["ended"] and at["shown"] != (at["held"] or "deleted"):
                raise Lost(f"{who} shows {at['shown']} as the server's text, which is {at['held']}; {said}")

    def alice_types(self, item):
        self.hers.pull()
        row = self.alice.db.fetchone("SELECT is_deleted FROM entries WHERE id = ?", (item.id,))
        if not row or row["is_deleted"]:
            return
        item.typed += 1
        text, seen = f"alice{item.typed}", self.alice.get_field_value(item.id, "password")
        self.alice.update_entry(item.id, fields=_fields(text))
        assert self.hers.push()["conflicts"] == []
        item.save(text, seen)
        self.log.append(["alice", self.items.index(item), text])

    def new_password(self):
        new = f"another-password-{len(self.passwords)}"
        change_keys(self.laptop, self.passwords[-1], new)
        self.laptop.unlock(new)
        _client(self.laptop, self.url).push()
        self.passwords.append(new)
        self.last = {}
        self.log.append(["new password"])

    def play(self, steps, items):
        self.begin(items)
        for step in steps:
            self.step(*step)
        # A new start, and what still waits goes out or has a way out.
        self.step("A", "reopen")
        self.step("A", "retry")
        self.step("A", "keep")
        self.step("B", "sync")
        for who in "AB":
            for number, (id_, at) in enumerate(self.texts(who).items()):
                if at["queued"] or at["asked"] or at["shown"] != (at["server"] or "deleted"):
                    raise Lost(f"item {number} does not come to rest in {who}: {at}")


def some_steps(rng, count, items, password=False):
    ways = {"type": 6, "delete": 1, "sync": 2, "retry": 2, "keep": 2, "take": 1, "reopen": 1}

    def one(who, nested):
        what = rng.choices(list(ways), list(ways.values()))[0]
        at = rng.randrange(items) if what in ("type", "delete") else None
        if not nested and not password and what != "reopen" and rng.random() < 0.2:
            hold = {"method": rng.choice(["POST", "GET"]), "mode": rng.choice(["before", "after"]), "nth": rng.randrange(2)}
            return (who, what, at, "online", hold, one("B" if who == "A" else "A", True))
        if what in ("sync", "reopen"):
            return (who, what, at)
        if what == "take":
            return (who, what, at, rng.choices(["online", "unread"], [3, 1])[0])
        return (who, what, at, rng.choices(list(HOW), [3, 4, 1, 2])[0])

    steps = []
    for number in range(count):
        if rng.random() < 0.12:
            steps.append(("alice", "type", rng.randrange(items)))
        else:
            steps.append(one(rng.choice("AB"), False))
        if password and number == count // 2:
            steps.append((None, "password"))
        elif password and number > count // 2 and rng.random() < 0.3:
            steps.append((rng.choice("AB"), "back"))
    return steps


@pytest.mark.parametrize("password", [False, True], ids=["one password", "a new password"])
@pytest.mark.parametrize("round_", range(ROUNDS))
def test_no_order_of_steps_in_two_windows_loses_a_text(server, tmp_path, monkeypatch, password, round_):  # noqa: F811
    """A new password (made on another device) sets aside what waits; its runs play no step in the middle."""
    monkeypatch.setattr(web_tab, "TAB", f"const PROFILE = {json.dumps(str(tmp_path / 'profile'))};\n" + WINDOW)
    browser, runs = Browser(*server, tmp_path), 4 if password else 14
    try:
        for seed in (*range(round_ * runs, (round_ + 1) * runs), *(() if round_ else SEES[password])):
            steps = some_steps(random.Random(f"{seed}/{password}"), 9, 3, password)
            try:
                browser.play(steps, 3)
            except AssertionError as err:
                raise AssertionError(f"run {seed}: {err}\n" + "\n".join(map(str, browser.log))) from err
    finally:
        browser.close()
