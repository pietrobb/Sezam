"""Explore EVERY order of events of the model, breadth first, and check the
properties. `python run.py list`, `python run.py WORLD [rule=value ...]`.

A state is stored as an 8 byte key. Two states get the same key if they differ
only in the names of random things (keys, tokens, contents) or in which of two
devices of the same person and kind is which. The first story found is a
shortest one, because the search goes breadth first.
"""
import gc
import json
import re
import sys
import time
from array import array
from hashlib import blake2b

import model as M
from model import (AREA_NAMES, LOST, NAMES, NEW, OUT, PASSWORD, SENTENCE, START, STATES, STEP, Stuck, bit, continues,
                   finished, is_member, next_way_out, person, right, state_of, team)
from worlds import WORLDS

IDS = re.compile(r"\d\d\d")


def twins():
    """Groups of devices that behave the same."""
    groups = {}
    for d, (_, p, kind) in enumerate(M.W.devices):
        groups.setdefault((p, kind, not M.W.typed_on or d in M.W.typed_on), []).append(d)
    return [g for g in groups.values() if len(g) > 1]


def rank(D):
    return (M.size(D.log) if D.log else -1, D.log.n if D.log else -1, D.seen, D.login.own if D.login else -1, D.rows,
            tuple(e[0] if e else 0 for e in D.unsent), tuple(map(len, D.old)), D.keys, len(D.aside))


def key_of(s, groups):
    if groups:
        order = list(range(len(s.devs)))
        for g in groups:
            ranked = sorted(g, key=lambda d: rank(s.devs[d]))
            for place, d in zip(g, ranked):
                order[place] = d
        if order != list(range(len(s.devs))):
            def turned(db):
                return db._replace(opened=(order.index(db.opened[0]),) + db.opened[1:]) if db.opened else db

            s = s._replace(devs=tuple(s.devs[d] for d in order), db=turned(s.db),
                           backups=tuple((turned(b[0]), b[1]) for b in s.backups) if any(b[0].opened for b in s.backups)
                           else s.backups)
    db = s.db
    skeleton, ids = [], []
    for thing in (db.log, db.acc, db.rows, db[3:], s.file, *s.backups, *s.devs, s.typed, s.holders, s.truth, (s.clock, s.left, s.forgot, s.ahead)):
        known = PARTS.get(id(thing))
        if known is None or known[0] is not thing:
            if len(PARTS) > 200000:
                PARTS.clear()
            text = repr(thing)
            known = PARTS[id(thing)] = (thing, IDS.sub("#", text), IDS.findall(text))
        skeleton.append(known[1])
        ids += known[2]
    names = {name: n for n, name in enumerate(dict.fromkeys(ids))}
    assert s.fresh < 1000
    numbers = array("H", map(names.__getitem__, ids)).tobytes()
    return int.from_bytes(blake2b("|".join(skeleton).encode() + numbers, digest_size=8).digest(), "little")


PARTS = {}                        # text of a part of a state, kept because the next state shares most parts


# ------------------------------------------------------------- the properties

def live(s):
    """Contents that are on the server (and open), on a device or in a list."""
    out = set()
    if not M.W.lying:
        for i, r in enumerate(s.db.rows):
            if r and not r[2] and (M.shared(i) or M.folder_keys(s.db, M.OWNER[i]) >> i & 1 or any(
                    person(d) == M.OWNER[i] and M.has_key(D, i) for d, D in enumerate(s.devs))):
                out.add(r[0])
    for D in s.devs:
        out.update(D.rows)
        out.update(e[0] for e in D.unsent if e)
        for o in D.old:
            out.update(o)
        if D.aside and M.rule("save") == "before download":
            out.update(D.aside)
    out.discard(0)
    return out


def vanished(s, new, decided, before):
    """Property 2: contents that were somewhere before this event and are now
    nowhere, nor replaced by somebody who had them in view, nor in a list a
    person has just gone through."""
    after = live(new)
    lost = before - after - decided - {e[0] for e in s.typed if e[2] & 10}
    if not lost:
        return set()
    over = {}
    for table in (s.typed, new.typed):
        for c, _v, _x, _b, olds, _copy in table:
            for o in olds:
                over.setdefault(o, set()).add(c)
    bad, copies = set(), {e[0]: e[5] for e in s.typed}
    for c in lost:
        if copies.get(c) in after:                          # the text it was copied from is still there
            continue
        if M.is_deleted(s, c) and not after & {e[0] for e in s.typed if e[0] in M.all_replaced(s, c)}:
            continue                                        # a delete mark, and what it deleted is nowhere either
        todo, done, ok = [c], set(), False
        while todo:
            x = todo.pop()
            if x in done:
                continue
            done.add(x)
            if x in after or x in decided:
                ok = True
                break
            todo.extend(over.get(x, ()))
        if not ok:
            bad.add(c)
    return bad


def leaks(s):
    """Contents on the server under a key that somebody holds who, by the admin's
    real decisions, may not read them."""
    holders = dict(s.holders)
    bad = {e[0]: e[3] for e in s.typed}
    return {(r[0], q) for r in s.db.rows if r and r[1] and bad.get(r[0]) for q in range(3)
            if bad[r[0]] & holders.get(r[1], 0) & bit(q)}


SEALS = {"push", "finish start", "remove", "remove again", "take right", "read only", "lower again", "new folder key", "admit",
         "admit back", "contact", "share private"}
NOT_A_CHANGE = {"finish start", "restore", "put back", "put back all", "wipe", "switch", "seize"}


def is_calm(s):
    """No failure of the server and no start so far."""
    return not M.W.lying and all(s.left[M.KINDS.index(k)] == M.W.budget.get(k, 0) for k in ("loss", "command", "stale", "seize", "forge"))


def check(s, label, new, decided, before):
    """All properties of one step. Returns names of what is broken, or counted."""
    out = []
    W = M.W
    # 2. nothing typed disappears
    for c in vanished(s, new, decided, before):
        why = why_lost(s, label, new, c)
        out.append(why if why[0] == "2" else "2 LOST TEXT: " + why)
    # 1. by the newest state the sealing device has seen
    if new.db.rows != s.db.rows and label[0] in SEALS:
        holders = dict(new.holders)
        for i, (r, old) in enumerate(zip(new.db.rows, s.db.rows)):
            if not r or r == old or not M.shared(i):
                continue
            a = M.AREA[i]
            ban = s.devs[label[1]].ban[a]
            ban &= ~sum(bit(q) for q in range(3)                             # let in again since, it has not seen it
                        if new.truth.right[q] != -1 and new.truth.right[q][a] >= 1)
            if holders.get(r[1], 0) & ban:
                out.append("1 SEALED FOR SOMEBODY THE DEVICE KNOWS AS REMOVED")
    # 1. by the real decisions of the admin
    if new.db.rows != s.db.rows or new.holders != s.holders:
        for _c, q in leaks(new) - (leaks(s) if label[0] != "finish start" else set()):
            out.append("1 LEAK WITHOUT ANY LOSS" if is_calm(new) else why_leak(s, label, new, q))
    if s.db.wait and new.db.head != s.db.head and label[0] not in NOT_A_CHANGE and not W.lying:
        out.append("1 THE SERVER TOOK A CHANGE WHILE IT WAITS FOR A START")
    if label[0] == "finish start":
        out += wrong_tick(s, label)
        out += left_out(s, label, new)
    out += signed_for_others(s, label, new)
    out += check_logins(s, label, new)
    # what "OK" does with the ticks it finds
    if label[0] == "look" and label[-1] == "OK":
        d, i = label[1], label[2]
        c, now = s.devs[d].old[i][0], M.current(s, d, i)
        if new.devs[d].unsent[i] and now and M.replaces(s, now, c):
            out.append("2 counted: \"OK\" puts an older text over a newer one, because it has a number from the hour when the server's "
                       "clock was ahead" if wrong_hour(M.number(s, c)) else "2 \"OK\" PUTS AN OLDER TEXT OVER A NEWER ONE")
        if not new.devs[d].unsent[i] and now and now != c and M.OWNER[i] == person(d) and M.replaces(s, c, now):
            out.append("2 counted: \"OK\" leaves one's own newer text in the file, because one of the two has a number from the hour "
                       "when the server's clock was ahead" if wrong_hour(M.number(s, now)) or wrong_hour(M.number(s, c)) else
                       "2 \"OK\" LEAVES ONE'S OWN NEWER TEXT IN THE FILE")
    if label[0] == "accept" and not W.lying:
        old, now = s.devs[label[1]].log, new.devs[label[1]].log
        if M.root(old) != M.root(now) and team(now).admin not in (s.truth.admin, person(label[1])):
            out.append("1 A DEVICE FOLLOWS SOMEBODY WHO MADE HIMSELF ADMIN")
    # G3: nobody takes over a row whose writer may not write there
    if label[0] in ("contact", "accept", "sign in", "download again") and new is not s:
        d = label[1]
        for i, (a, b) in enumerate(zip(s.devs[d].rows, new.devs[d].rows)):
            r = (new.db if new.db.rows == s.db.rows or not W.lying else s.db).rows[i]
            if b and a != b and M.shared(i) and r and r[0] == b and right(new.devs[d].log, r[3], M.AREA[i]) < 2:
                out.append("1 A DEVICE TAKES OVER WHAT SOMEBODY WROTE WHO MAY NOT")
    # a conflict nobody needs
    for D, old in zip(new.devs, s.devs):
        if D is not old:
            for i, e in enumerate(D.unsent):
                if e and not old.unsent[i] != e and D.rows[i] != old.rows[i] and e[1] != D.rows[i] \
                        and M.replaces(new, e[0], D.rows[i]):
                    out.append("3 minor: a conflict with one's own earlier edit")
    return out


def wrong_hour(number):
    return M.clocked() and number >= M.LATER


def signed_for_others(s, label, new):
    """The admin seals and signs rows again. Was one of them written by somebody who
    had no right to, without anybody choosing it?"""
    if label[0] not in SEALS - {"push", "contact"} or label[0] == "finish start" and not label[3]:
        return []
    flags, out = {e[0]: e[2] for e in s.typed}, []
    for i, (old, r) in enumerate(zip(s.db.rows, new.db.rows)):
        if old and r and old != r and M.shared(i) and old[0] == r[0] and old[3] != r[3] and flags.get(r[0], 0) & 4:
            D = s.devs[label[1]]
            knew = (right(D.log, old[3], M.AREA[i]) < 2 or label[0] == "finish start" and right(
                new.db.log, old[3], M.AREA[i]) < 2) and D.rows[i] != old[0]
            # if his device has it already, it took it while its log still let that person write: nobody can tell
            out.append("1 THE ADMIN SIGNS WHAT SOMEBODY WROTE WHO MAY NOT, and his device knew it" if knew else
                       "1 counted: the admin signs what a removed person wrote, nobody had told him")
    return out


def check_logins(s, label, new):
    """Passwords: the newest one stays, an older one never comes back unnoticed."""
    out = []
    for p in range(3):
        a, b = s.db.acc[p].login, new.db.acc[p].login
        if a and b and a.pw == s.truth.pws[p] and b.pw != a.pw and new.truth.pws[p] == a.pw and label[0] in (
                "contact", "admit", "admit back", "finish start", "type password"):
            out.append("1 counted: an older login record replaces the newest one, because it has a number from the hour when the "
                       "server's clock was ahead" if wrong_hour(b.number) else
                       "1 PASSWORD: an older login record replaces the newest one")
        if b and b.pw != new.truth.pws[p] and new.db.acc[p].status == 1 and label[0] != "use shares":
            if not (a and a.pw != s.truth.pws[p] and s.db.acc[p].status == 1):
                if new.file and new.file[1][p] and new.file[1][p].number > b.number:
                    out.append("1 PASSWORD: the server gives out an older password although the information file knows better")
                else:
                    out.append("1 counted: the server gives out a login record with an older password ("
                               + ("the information file is lost" if not new.file else
                                  "disk image with its files" if label[0] == "put back all" else label[0]) + ")")
    return out


def check_state(s, states):
    """Properties 4 and 5 and "in step means equal", for one state."""
    out, W, calm = [], M.W, is_calm(s)
    for d, st in enumerate(states):
        D, p = s.devs[d], person(d)
        if calm and st in (LOST, START):
            out.append(f"7 TROUBLE WITHOUT A LOSS: a device says \"{st}\"")
        if st == PASSWORD and s.db.acc[p].login.pw == D.login.pw:
            out.append("3 minor: asks for the password although it was not changed")
        if st == OUT and s.db.log and is_member(s.db.log, p):
            if calm and s.truth.right[p] != -1:
                out.append("7 TROUBLE WITHOUT A LOSS: a member's device says \"Not in the team\"")
        if st == STEP and D.seen == s.db.head and not M.page(d) and D.log == s.db.log and not W.lying:
            for i, r in enumerate(s.db.rows):
                if M.may_read(s.db.log, p, i) and D.rows[i] != (r[0] if r else 0) and not (
                        r and (not M.opens_here(D, r, i) or not M.writer_ok(s.db.log, r, i))):
                    out.append("6 \"In step\" but not the same rows as the server")
    for i, r in enumerate(s.db.rows):
        if r and not r[2] and not M.shared(i) and s.db.acc[M.OWNER[i]].login and not (
                M.folder_keys(s.db, M.OWNER[i]) >> i & 1 or any(
                    person(d) == M.OWNER[i] and M.has_key(D, i) for d, D in enumerate(s.devs))):
            lost = [W.budget.get(k, 0) - s.left[M.KINDS.index(k)] for k in ("loss", "lost", "file")]
            out.append("2 counted: a private item on the server opens for nobody: a second loss brought it back from another backup, the "
                       "information file was lost or went back in between, and the only device that had the key is lost"
                       if lost[0] > 1 and lost[1] and (lost[2] or "put back all" in W.losses) else
                       "2 A PRIVATE ITEM ON THE SERVER OPENS FOR NOBODY")
    if s.db.log and not W.lying:
        for i, r in enumerate(s.db.rows):
            if r and M.CREATOR[i] >= 0 and r[4] != M.CREATOR[i]:
                out.append("2 THE CREATOR OF AN ITEM MAY NOT EDIT IT ANY MORE")
            if r and M.shared(i) and not r[2] and right(s.db.log, r[3], M.AREA[i]) < 2:
                out.append("6 a row on the server is signed by somebody who may not write there")
    return out


def why_lost(s, label, new, c):
    kind, flags = label[0], next((e[2] for e in s.typed if e[0] == c), 0)
    if flags & 64:
        return ("2 counted: a program had damaged the row, the start put an older copy in its place; the text is in the saved "
                "copy of its device, but the list does not show it")
    if flags & 32 and kind in ("restore", "put back", "put back all", "wipe"):
        return "2 counted: a start chose an older text by hand, then the server lost it a second time"
    if kind in ("restore", "put back", "put back all", "wipe", "spoil"):
        pages = [d for d in range(len(M.W.devices)) if M.page(d)]
        lost_dev = s.left[M.KINDS.index("lost")] < M.W.budget.get("lost", 0)
        if lost_dev:
            return "2 counted: only the server had it (its device was lost), then the server lost it"
        if pages:
            return "2 counted: typed in the browser, only the server had it, then the server lost it"
        return "only the server had it, then the server lost it"
    if kind == "look":
        return "in the list, " + label[-1]
    if M.W.lying and kind == "contact" and any(a == c and b for a, b in zip(s.devs[label[1]].rows, new.devs[label[1]].rows)):
        return "a liar shows two devices two histories and later the longer one to both"
    if M.W.lying and kind == "accept" and label[-1] and label[-1][0] in ("knows", "hides", "mixes"):
        return "a liar falsely says that it knows the device's last commit, so its newer text counts as news"
    return "at the step \"" + kind + "\""


def left_out(s, label, new):
    """A start whose maker only pressed OK: which shared items are gone, and who could
    not be ticked?"""
    out, D = [], s.devs[label[1]]
    for i, (r, n) in enumerate(zip(s.db.rows, new.db.rows)):
        if label[3] and r and M.shared(i) and not r[2] and not n and not M.is_deleted(s, r[0]):
            out.append("2 THE ADMIN PRESSED OK AND AN ITEM HIS OWN DEVICE HOLDS IS GONE FROM THE FOLDER" if D.rows[i] == r[0] else
                       "2 counted: the start leaves out an item his device did not have, written by somebody who is not ticked")
    return out


def wrong_tick(s, label):
    """A start gives somebody what the admin had taken away. Did anybody's device know?"""
    d, ticked = label[1], label[2]
    out = []
    for q, rights in ticked:
        mine = s.truth.right[q]
        if mine != -1 and all(x <= y for x, y in zip(rights, mine)):
            continue

        def knows(k):
            m = team(k).members[q]
            if not m:
                return bool(team(k).removed & bit(q))
            return mine != -1 and any(x > y for x, y in zip(rights, m[1]))

        if M.rule("rights_shown") == "no" and mine != -1:
            out.append("1 A RIGHT GIVEN BACK and no screen showed it")
            continue
        what = "WRONG TICK" if mine == -1 else "A RIGHT GIVEN BACK that the screen showed"
        if any(knows(k) for k in s.db.ends):
            out.append(f"1 {what} ALTHOUGH A DEVICE HAD TOLD THE SERVER")
            continue
        if s.file and any(knows(k) for k in (s.file[0], *s.file[2]) if M.root(k) == M.root(s.devs[d].log)):
            out.append(f"1 {what} ALTHOUGH THE INFORMATION FILE KNEW IT")
            continue
        if not s.file and s.left[M.KINDS.index("file")] == M.W.budget.get("file", 0) and not M.W.lying:
            out.append(f"1 {what} ALTHOUGH NO INFORMATION FILE WAS LOST")
            continue
        others = [e for e, D in enumerate(s.devs) if D.log and knows(D.log)]
        why = ("a device knew it but had not been in contact since the loss" if others else
               "no device knew it any more, or none had learned it yet")
        file = "the information file was lost" if not s.file else "the information file went back with the disk image"
        out.append(f"1 counted: {what}, {why}; {file}")
    return out


def why_leak(s, label, new, q):
    kind = label[0]
    if kind == "forge":
        return "1 counted: the server runs on the old team list and the former admin is admin there"
    if kind == "finish start":
        given = dict(label[2]).get(q)
        if given and (new.truth.right[q] == -1 or any(x > y for x, y in zip(given, new.truth.right[q]))):
            return "1 counted: a start had the removed person in the team, nobody had told the admin"
        return "1 THE START SEALS A TEXT FOR SOMEBODY WHO WAS NEVER TO HAVE IT"
    if kind in ("restore", "put back", "put back all"):
        return "1 counted: older database, row was already readable"
    log = new.db.log
    if s.left[M.KINDS.index("seize")] < M.W.budget.get("seize", 0) and not log.prev and log.n and log.admin != new.truth.admin:
        return "1 A MEMBER MADE HIMSELF ADMIN AND THE OTHERS FOLLOWED"
    first = log
    while first.prev and first.prev.n != -1:
        first = first.prev
    if log.n:
        return "1 counted: a start had the removed person in the team, nobody had told the admin"
    return "1 counted: the server runs on the old team list after a disk image was put back"


# --------------------------------------------------------------- the way out

class WayOut:
    """Property 3. From a state, no more failures, everybody does his step."""

    def __init__(self, groups):
        self.groups = groups
        self.known = {}

    def calm(self, s):
        return M.tidy(s._replace(left=(0,) * len(s.left), backups=(), ahead=0))

    def __call__(self, s, story=False):
        """(starts, clicks "accept" per device, requests to be admitted per person, invitations
        opened per person, bits: who asks although the start could name him; who asks with a
        device that lacks his newest key while his other device has it) or a text."""
        s = self.calm(s)
        path, seen, steps, s_at = [], {}, [], {}
        while True:
            k = key_of(s, ())
            if k in self.known and not story:
                end = self.known[k]
                break
            if k in seen:
                end = "goes round in a circle"
                break
            seen[k] = 1
            s_at[k] = s
            path.append((k, None))
            if len(path) > 70:
                end = "goes round in a circle"
                break
            if finished(s):
                end = (0, (0,) * len(M.W.devices), (0, 0, 0), (0, 0, 0), 0)
                break
            try:
                label, new, decided = next_way_out(s)
            except Stuck as e:
                end = "no way out: " + str(e)
                break
            path[-1] = (k, label)
            steps.append((label, s, new))
            s = M.tidy(new)
        for k, label in reversed(path):
            if not isinstance(end, str) and label:
                end = count_step(end, label, s_at[k])
            self.known[k] = end
        return (end, steps) if story else end


def count_step(end, label, s):
    """One step of the way out, counted from the end backwards."""
    starts, clicks, asks, joins, odd = end
    kind, p = label[0], person(label[1]) if len(label) > 1 else None
    if kind == "finish start":
        starts += 1
        known = [s.devs[label[1]].log] + M.elsewhere(s, label[1])
        for q in range(3):                                  # every known log names him with his newest key, which he has
            if asks[q] and not odd & bit(q + 3) and q != person(label[1]) and has_own_key(s, q) and all(
                    is_member(k, q) and team(k).members[q][0] == s.truth.keys[q] for k in known):
                odd |= bit(q)
    elif kind == "accept":
        clicks = M.put(clicks, label[1], clicks[label[1]] + 1)
    elif kind == "ask":
        asks = M.put(asks, p, asks[p] + 1)
        if s.truth.keys[p] not in s.devs[label[1]].keys and any(
                person(e) == p and s.truth.keys[p] in D.keys for e, D in enumerate(s.devs)):
            odd |= bit(p + 3)                               # his other device brings the newest key, then the request ends
    elif kind == "join":
        joins = M.put(joins, p, joins[p] + 1)
    return starts, clicks, asks, joins, odd


def has_own_key(s, q):
    """Does a device of this person, or a login record, hold his newest key?"""
    k = s.truth.keys[q]
    return any(person(d) == q and k in D.keys for d, D in enumerate(s.devs)) or any(
        L and k in L.keys for L in [s.db.acc[q].login] + ([s.file[1][q]] if s.file else []))


def more_steps(s, end):
    """Promise 3: one start, one click per device. Who needs more? Only these kinds
    of person may, once, and each is counted; anybody else is a breach."""
    out = []
    first = M.first_keys()
    for q in range(3):
        if end[3][q]:
            out.append("3 counted: has neither a device nor a login record any more: he joins by invitation")
        if not end[2][q]:
            continue
        log = s.db.log
        if end[4] & bit(q) and M.W.ticks != "any":
            out.append("3 ASKS TO BE ADMITTED although the admin's device knew the keys he has")
        elif end[2][q] > 1 or log and s.db.asks[q] and not end[0]:
            two = s.truth.keys[q] != first[q] and sum(person(d) == q for d in range(len(s.devs))) > 1
            out.append("3 counted: asks twice, because a newer login record of his other device ended his first request"
                       if two and end[2][q] + bool(s.db.asks[q]) == 2 else "3 ASKS MORE THAN ONCE TO BE ADMITTED")
        elif not first[q]:
            out.append("3 counted: joined later than the admin's device or the running log knows: he asks to be admitted")
        elif s.truth.keys[q] != first[q]:
            out.append("3 counted: his personal keys changed: he asks to be admitted (" + (
                "for nothing: his other device brings the new ones, and the request ends)" if end[4] & bit(q + 3) else
                "the admin's device or the running log knows only the old ones)" if has_own_key(s, q) else
                "the new ones were only on the server that was lost)"))
        elif M.W.ticks == "any":
            out.append("3 counted: the admin had not ticked him: he asks to be admitted")
        else:
            out.append("3 ASKS TO BE ADMITTED although nothing about him changed")
    return out


# ------------------------------------------------------------ the exploration

def explore(world, rules, limit=10 ** 9, depth=10 ** 9, quiet=False, stop_at_first=None, way_out=True):
    M.configure(world, **rules)
    groups = twins()
    way = WayOut(groups)
    start = M.first_state()
    if world.lying:
        start = M.remember(start)
    start = M.tidy(start)
    seen = {key_of(start, groups)}
    parent, event, labels, label_no = array("I", [0]), array("I", [0]), [None], {None: 0}
    level = [(0, start)]
    found, counts, states_seen, combos = {}, {}, {}, set()
    began = time.time()
    level_no, done, steps_taken, complete = 0, 0, 0, True

    def note(what, index, last=None):
        counts[what] = counts.get(what, 0) + 1
        if what not in found:
            found[what] = (index, last)

    while level and level_no < depth:
        nxt = []
        for index, s in level:
            done += 1
            states = [state_of(s, d) for d in range(len(world.devices))]
            for st in states:
                states_seen[st] = states_seen.get(st, 0) + 1
            for what in check_state(s, states):
                note(what, index)
            before = live(s)
            if way_out:
                end = way(s)
                if isinstance(end, str):
                    note("3 STUCK: " + end, index)
                elif not world.lying:                       # a liar can ask for as many starts as he likes
                    if end[0] > 1:
                        note("3 more than one start needed", index)
                    # a start of somebody who is not the admin any more is a second one to accept
                    extra = bool(s.db.log and s.db.log.n and not s.db.wait and s.db.log.admin != s.truth.admin)
                    if any(n > 1 + (extra and st == START) for n, st in zip(end[1], states)):
                        note("3 more than one \"accept\" on a device", index)
                    for what in more_steps(s, end):
                        note(what, index)
            if s.left[2] and "remove" in world.team:
                for d in range(len(world.devices)):
                    if M.entitled(s, d) and s.devs[d].seen == s.db.head and M.same_state(s, d):
                        for q in world.concerns:
                            if q != person(d) and is_member(s.db.log, q) and M.remove(s, d, q) is None:
                                note("1 A REMOVAL IS REFUSED although the admin's device is in step", index)
            for label, new, decided in M.steps(s):
                steps_taken += 1
                for what in check(s, label, new, set(decided), before):
                    note(what, index, label)
                new = M.tidy(new)
                k = key_of(new, groups)
                if k in seen:
                    continue
                seen.add(k)
                n = label_no.get(label)
                if n is None:
                    n = label_no[label] = len(labels)
                    labels.append(label)
                nxt.append((len(parent), new))
                parent.append(index)
                event.append(n)
            if stop_at_first and any(w.startswith(stop_at_first) for w in found):
                nxt = []
                complete = False
                break
            if len(parent) > limit:
                complete = False
                break
        if not complete:
            break
        level = nxt
        level_no += 1
        if not quiet and time.time() - began > 5:
            print(f"  depth {level_no}: {len(parent)} states, {len(level)} new, {time.time() - began:.0f} s", flush=True)
    if level and complete:
        complete = False
    result = dict(world=world.name, rules={k: v for k, v in rules.items()}, states=len(parent), steps=steps_taken,
                  depth=level_no, complete=complete, seconds=round(time.time() - began, 1),
                  states_seen=states_seen, counts=counts, stories={})
    for what, (index, last) in found.items():
        path = []
        while index:
            path.append(labels[event[index]])
            index = parent[index]
        path.reverse()
        if last:
            path.append(last)
        result["stories"][what] = tell(world, path, way if what[0] == "3" and "minor" not in what else None)
    return result


# ---------------------------------------------------------- stories in words

def device(d):
    return M.W.devices[d][0]


def item(i):
    return M.W.items[i][0]


def tell(world, path, way=None):
    s = M.first_state()
    if world.lying:
        s = M.remember(s)
    s = M.tidy(s)
    lines = []
    for label in path:
        for other, new, _ in M.steps(s):
            if other == label:
                break
        else:
            lines.append(f"?? {label}")
            break
        lines.append(sentence(label, s, new))
        s = M.tidy(new)
    if way:
        end, steps = WayOut(way.groups)(s, story=True)
        lines.append("-- from here everybody does what his device says:")
        for label, a, b in steps[:25]:
            lines.append("   " + sentence(label, a, b))
        lines.append("   => " + (end if isinstance(end, str) else f"synchronised, {end[0]} start(s), clicks {end[1]}"))
    return lines


def sentence(label, s, new):
    kind = label[0]
    d = label[1] if len(label) > 1 and isinstance(label[1], int) else None
    who = device(d) if d is not None and kind not in ("restore", "put back", "put back all", "spoil", "switch", "forged row") else ""
    lie = ""
    if M.W.lying and kind in ("push", "contact", "sign in", "accept", "type password", "finish start") and isinstance(label[-1], tuple):
        x = label[-1]
        lie = " [" + {"knows": "the server falsely says that it knows the device's last commit",
                      "waits": "the server claims that it lost data", "hides": "the server leaves out a row: ",
                      "mixes": "the server shows, with the log of now, the rows of its state no. "}[x[0]] + (
                          item(x[1]) if x[0] == "hides" else str(x[1]) if x[0] == "mixes" else "") + "]"
    if kind == "switch":
        return f"The lying server goes on from its older state no. {label[1]}."
    if kind == "contact":
        was = state_of(s, d)
        if M.W.lying:
            return f"{who} synchronises{lie}."
        if was in (LOST, START):
            return f"{who} asks the server, sees \"{was}\", hands in its team log" + (
                "; now the server knows that it lost data." if new.db.wait and not s.db.wait else ".")
        if new.devs[d].seen == s.devs[d].seen and new.db != s.db:
            return f"{who} gives its newer login record to the server."
        return f"{who} synchronises."
    if kind == "command":
        return "The operator runs new-start (prints a code, the server waits)."
    if kind == "finish start":
        names = [NAMES[q] + "".join(
            (" (" if a == 0 else ", ") + (("writes in ", "reads ", "nothing in ")[2 - r]) + AREA_NAMES[M.W.areas[a]]
            for a, r in enumerate(rights)) + ")" for q, rights in label[2]]
        return (f"{who} makes the new start number {new.db.log.n}, in the team: {', '.join(names) or 'nobody else'}"
                + ("." if label[3] else "; the admin changes the ticks on the items.") + lie)
    person_ = NAMES[label[2]] if len(label) > 2 and isinstance(label[2], int) and kind not in (
        "push", "edit", "delete", "look", "resolve", "right gone", "move") else ""
    where = AREA_NAMES[M.W.areas[label[3]]] if len(label) > 3 and kind in (
        "take right", "read only", "share", "set right again", "lower again") else ""
    it = item(label[2]) if len(label) > 2 and isinstance(label[2], int) and not person_ else ""
    text = {
        "push": f"{who} sends its edit of {it}.", "edit": f"{who}: somebody types a new text into {it}.",
        "delete": f"{who}: somebody deletes {it}.", "sign in": f"{who}: signs in on the new, empty device.",
        "accept": f"{who} accepts the start and downloads again.",
        "type password": f"{who}: the person types the password the server has.",
        "look": f"{who}, list of the saved copy, {it}: {label[-1]}.",
        "resolve": f"{who}, conflict on {it}: keep {label[-1]}.",
        "right gone": f"{who} keeps the edit of {it} as a private item (the right is gone).",
        "start download": f"{who} saves its copy and begins to download again.",
        "ask": f"{who} asks to be admitted.", "join": f"{who} opens the invitation and asks to be admitted.",
        "remove": f"{who}: the admin removes {person_}.",
        "remove again": f"{who}: the admin removes {person_} again.",
        "lower again": f"{who}: the admin takes {person_}'s right to {where} away again.",
        "move": f"{who}: somebody moves the text of {it} to {item(label[3]) if len(label) > 3 and kind == 'move' else ''}.",
        "share private": f"{who}: the admin shares his private folder with {person_}.",
        "seize": f"{who}: {NAMES[person(d)] if d is not None else ''} uses the operator's code and makes a start in his own name.",
        "forge": f"{who}: with the old key, on the log from before the handover, a right for {person_} is signed and handed in.",
        "forget": f"{who}: the admin forgets his password.",
        "use shares": f"{who}: the printed shares open the vault, the admin types a new password.",
        "misplaced": f"{who} is told that the folder now lies in another shared folder.",
        "forged row": f"Carol writes into {item(label[1]) if kind == 'forged row' else ''} with a key she still has; the lying server takes it.",
        "remove waits": f"{who}: the admin removes {person_}; the removal waits on the device.",
        "take right": f"{who}: the admin takes {person_}'s right to {where} away.",
        "read only": f"{who}: the admin lowers {person_} to reading {where}.",
        "share": f"{who}: the admin shares {where} with {person_} for writing.",
        "set right again": f"{who}: the admin sets {person_}'s right to {where} again.",
        "share waits": f"{who}: the admin shares the folder with {person_}; the change waits on the device.",
        "hand over": f"{who}: the role of admin goes to {person_}.",
        "invite": f"{who}: the admin invites {person_}.", "admit": f"{who}: the admin admits {person_}.",
        "admit back": f"{who}: the admin admits {person_}.",
        "new folder key": f"{who}: the admin makes a new folder key.",
        "new keys": f"{who}: the person makes new keys for himself.",
        "password": f"{who}: the person changes the password.",
        "lose device": f"{who} is lost; an empty device takes its place.",
        "download again": f"{who}: \"download again\" from Settings.",
        "open start": f"{who} opens the start with the operator's code.",
        "backup": "The server makes a backup.",
        "restore": f"The operator restores backup {label[1] + 1} by the command." if kind == "restore" else "",
        "put back": "An older disk image of the database is put back without the command." if kind == "put back" else "",
        "put back all": "An older disk image is put back, with the files beside the database." if kind == "put back all" else "",
        "wipe": "The database is lost, the server starts empty.",
        "clock ahead": "The server's clock is wrong now: far ahead.", "clock right": "The server's clock is right again.",
        "lose file": "The information file is lost.", "spoil": f"{item(label[1])} on the server is damaged and opens for nobody."
        if kind == "spoil" else "",
    }[kind]
    return text + lie


def show(result, out=sys.stdout):
    print(f"\n=== {result['world']} {result['rules'] or ''}: {result['states']} states, {result['steps']} steps, depth "
          f"{result['depth']}, {'COMPLETE' if result['complete'] else 'NOT complete'}, {result['seconds']} s", file=out)
    print("    device states seen: " + ", ".join(f"{k} {v}" for k, v in sorted(result["states_seen"].items())), file=out)
    for what in sorted(result["counts"]):
        print(f"  * {what}  ({result['counts'][what]} times). Shortest story:", file=out)
        for n, line in enumerate(result["stories"][what], 1):
            print(f"      {n}. {line}" if not line.startswith(("--", "   ")) else f"      {line}", file=out)
    out.flush()


def main(args):
    gc.disable()                  # no cycles here, and scanning millions of tuples takes most of the time
    if not args or args[0] == "list":
        for name, w in WORLDS.items():
            print(name, [x[0] for x in w.devices], dict(w.budget), sorted(w.team), sorted(w.losses))
        return
    name, rules, options = args[0], {}, {}
    for a in args[1:]:
        k, v = a.split("=", 1)
        (options if k in ("limit", "depth", "out", "stop") else rules)[k] = v
    result = explore(WORLDS[name], rules, int(options.get("limit", 10 ** 9)), int(options.get("depth", 10 ** 9)),
                     stop_at_first=options.get("stop"))
    show(result)
    if "out" in options:
        with open(options["out"], "a") as f:
            f.write(json.dumps(result) + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])
