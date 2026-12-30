"""One story told to the model and to the real program at the same time (program.py), and what differs between them.

After each step both make a picture of the device that acted and of the server; at the end, when everybody has done what his
device says, of all devices. The first difference ends the telling. How a step is told:

- plainly: the message arrives, the reply comes back, the device pulls;
- the k-th request lost: nothing may have happened, or, where the program needs several requests, all of it; the person tries again;
- the reply to the k-th request lost: the same, and the device goes on without having heard anything.

Only requests that can change something count. The model is never asked what the program did, and the program never helped.
After a cut something may differ until the device synchronises once more: that is noted, and the story goes on. If the person types
next in the story, he does it before that synchronisation. What differs then too, differs for good. A step the rules do not offer
(a removed person sends his edit) is asked of the program all the same.
"""
from __future__ import annotations

import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import NamedTuple
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))    # the model is a program of its own, with plain imports

import model as M  # noqa: E402
import run  # noqa: E402
from worlds import WORLDS  # noqa: E402

from tests.model import program as P  # noqa: E402
from tests.schema_double import Maria  # noqa: E402

MESSAGES = {"push", "remove", "share", "read only", "take right", "share private", "hand over", "new keys", "password",
            "new folder key", "admit", "admit back", "remove again", "lower again", "set right again", "type password",
            "invite", "sign in", "use shares"}
NO_DEVICE = {"backup", "restore", "put back", "put back all", "wipe", "lose file", "command", "spoil", "clock ahead", "clock right",
             "switch", "forged row"}
SAME_KIND = {"remove waits": "remove", "share waits": "share"}      # names only a planted mistake gives


class Difference(NamedTuple):
    step: int                   # counted from 1; 0 is the first state
    sentence: str               # the step, in the words of the model
    what: str
    model: object
    program: object
    package: str = ""           # what the program lacks, if it says so itself

    def words(self) -> str:
        return f"{self.what}: by the rules {_plain(self.model)}, the program {_plain(self.program)}"


def _plain(value) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, dict):
        return ", ".join(f"{('nothing in', 'reads', 'writes in')[level]} {folder}" for folder, level in value.items())
    return ", ".join(value) or "nobody or nothing" if isinstance(value, list) else str(value)


class Telling:
    def __init__(self, server: P.Server, story: dict, lose: tuple | None = None, plain: Difference | None = None):
        """``lose``: (step, k, "request" or "reply"). ``plain``: where the story ends without a cut; it goes no further with one."""
        self.plain, self.waited = plain, []         # what differed after the cut, and no more after one synchronisation
        self.told_before = 0                        # the step that happened before that synchronisation
        self.server, self.story, self.lose, self.lost = server, story, lose, lose and lose[1:]
        world = WORLDS[story["world"]]
        self.world = world._replace(budget={**world.budget, **story.get("budget", {})})
        self.texts, self.requests, self.labels, self.left_out = {0: P.NOTHING}, {}, {}, []
        self.words = {}                     # the model's number of a password -> what is typed

    # ------------------------------------------------------------ the model's side

    def _learn_texts(self, s) -> None:
        for c, _number, flags, _, _, copy_of in s.typed:
            if c not in self.texts:
                self.texts[c] = P.NOTHING if flags & 1 else self.texts.get(copy_of) if copy_of else f"text {c}"

    def _learn_password(self, s, d: int, word: str) -> None:
        """The same password has another number in a story in which the edits went out first."""
        self.words.setdefault(s.truth.pws[M.person(d)], word)

    def _password(self, number: int) -> str:
        return self.words.setdefault(number, P.password(number))

    def _offered(self, s, label):
        """This step under the right rules; or the one of its kind on the same device that comes first (other ticks)."""
        label = _tuple(label)
        kind = SAME_KIND.get(label[0], label[0])
        steps = list(M.steps(s))
        exact = [x for x in steps if x[0] == (kind, *label[1:])]
        near = [x for x in steps if x[0][:2] == (kind, *label[1:2])] if kind in ("finish start", "remove", "share") else []
        return (exact or near or [None])[0]

    def device_picture(self, s, d: int, says: bool = True) -> dict:
        name, D = self.world.devices[d][0], s.devs[d]
        out = {f"{name} says": M.state_of(s, d)} if says else {}
        if not D.login:
            return out
        for i, item in enumerate(self.world.items):
            mine = D.unsent[i]
            out[f"{name} shows {item[0]}"] = self.texts[mine[0] if mine else D.rows[i]]
            out[f"{name} has not sent {item[0]}"] = bool(mine)
            out[f"{name} asks which version of {item[0]}"] = M.in_conflict(s, d, i)
            if D.old[i]:
                out[f"{name} has a saved copy of {item[0]}"] = [self.texts[c] for c in D.old[i]]
        out[f"{name} opens with"] = self._password(D.login.pw)
        out[f"{name} waits for"] = []
        return out

    def server_picture(self, s) -> dict:
        db, out = s.db, {"the server waits for a start": bool(s.db.wait)}
        for i, item in enumerate(self.world.items):
            r = db.rows[i]
            out[f"the server has {item[0]}"] = P.NOTHING if not r else P.CLOSED if r[2] else self.texts[r[0]]
            there = r and not r[2] and self.texts[r[0]] != P.NOTHING
            out[f"on the server {item[0]} opens for"] = [P.NAMES[p] for p in range(3) if there and self._opens(s, r, i, p)]
        members = M.team(db.log).members if db.log else (0, 0, 0)
        areas = [a for a in range(len(self.world.areas)) if db.log and M.team(db.log).keys[a]]
        for p, m in enumerate(members):
            out[f"{P.NAMES[p]} in the team"] = "no" if not m else "admin" if M.team(db.log).admin == p else {
                P.FOLDERS[self.world.areas[a]]: m[1][a] for a in areas}
            login = db.acc[p].status == 1 and db.acc[p].login
            out[f"{P.NAMES[p]} signs in with"] = self._password(login.pw) if login else P.NOTHING
            out[f"the own keys of {P.NAMES[p]}"] = _which_keys(login and len(login.keys))
            out[f"{P.NAMES[p]} asks to be admitted"] = bool(db.asks[p])
        return out

    def _opens(self, s, r, i, p) -> bool:
        if M.shared(i):
            return bool(dict(s.holders).get(r[1], 0) >> p & 1)
        return M.OWNER[i] == p

    # ------------------------------------------------------------ both sides

    def tell(self) -> Difference | None:
        M.configure(self.world)
        s = M.tidy(M.first_state())
        self._learn_texts(s)
        self.server.start(Maria())
        self.line = P.Line()
        self.program = P.Program(self.server, self.world, Path(tempfile.mkdtemp()))
        with P.quick_passwords(), mock.patch.object(urllib.request, "urlopen", self.line):
            try:
                self.program.set_up()
                return self._all_equal(0, "at the beginning", s) or self._steps(s)
            except P.NotYet as lacking:
                return Difference(0, "at the beginning", str(lacking), "", "", lacking.package)
            finally:
                self.program.close()

    def _steps(self, s) -> Difference | None:
        number = 0
        for label in self.story["steps"]:
            number += 1
            if number == self.told_before:
                continue
            found = self._offered(s, label)
            if found is None and (label[0] in NO_DEVICE or not self.program.can(*label)):
                self.left_out.append(number)                # it does not happen here, or the program does not offer it either
                continue
            found = found or (_tuple(label), s)             # nothing may change by it
            s, difference = self._step(number, s, *found[:2])
            if difference:
                return difference
        while not M.finished(s):
            number += 1
            s, difference = self._step(number, s, *M.next_way_out(s)[:2])
            if difference:
                return difference
        for d in range(len(self.world.devices)):
            s = self._contact(s, d)
            if self.program.vaults[d]:
                self.program.contact(d)
        return self._all_equal(number + 1, "everybody has done what his device says", s)

    def _step(self, number: int, s, label, new):
        """One step on both sides; (the model's next state, the difference)."""
        sentence, d = run.sentence(label, s, new), None if label[0] in NO_DEVICE else label[1]
        self._learn_texts(new)
        self.labels[number] = label
        sent, after = s, [self._contact(new, d) if label[0] == "contact" else new]
        if label[0] == "push":                              # the program sends all it has
            after = [self._send_all(new, d)]
        elif label[0] in MESSAGES and (sent := self._send_all(s, d)) is not s and (also := self._offered(sent, label)):
            after.append(also[1])                           # edits may go out with any other message of their device
            self._learn_texts(also[1])
            self._learn_password(also[1], d, self._password(new.truth.pws[M.person(d)]))
        if label[0] == "invite" and self.lose and self.lose[0] == number:
            after = []                                      # a link that nobody got invites nobody: once more
        try:
            if self.lose and self.lose[0] == number:
                first, self.lose = self.lose[1:] == (1, "request"), None
                if label[0] == "push":                      # what can go only after a pull goes out in the same push
                    after.append(self._sent(self._contact(new, d), d))
                self._program(label, new, self.lost)
                if self.line.pulled:                        # it asked at once whether the server has it, and knows more now
                    s, sent, *after = [self._contact(M.type_password(x, d) or x, d) for x in (s, sent, *after)]
                was, s, difference = self._compare(number, sentence, [s, sent, *after] if first else [*after, s, sent], label, False)
                again = None if difference or any(was is x for x in after) else self._offered(s, label)
                return self._step(number, s, *again[:2]) if again else (M.tidy(s), difference)
            self._program(label, new)
            self.requests[number] = self.line.sent
            if label[0] in MESSAGES:
                after = [self._contact(label[0] == "password" and M.type_password(x, d) or x, d) for x in after]
                after = [self._send_all(x, d) for x in after] if label[0] == "push" else after
                self.program.contact(d)
        except P.NotYet as lacking:
            return new, Difference(number, sentence, str(lacking), "", "", lacking.package)
        self.server.time_passes()
        asked = label[0] in MESSAGES or label[0] == "contact"      # only then the device knows more about the server
        _was, s, difference = self._compare(number, sentence, after, label, asked)
        return M.tidy(s), difference

    def _compare(self, number, sentence, states, label, says):
        """Which of these states of the model the program is in: (this one, what it is now, what differs). After a cut the person
        presses "synchronise" once if something differs: is it over then, or never?"""
        d = None if label[0] in NO_DEVICE else label[1]
        s, difference = self._which(number, sentence, states, d, says)
        if not difference or not self.lost or d is None or alike(difference, self.plain):
            return s, s, difference
        went_on = self._goes_on(number, states, d)
        self.program.push(d)
        self.program.contact(d)
        self.server.time_passes()
        typed = [label[0] in ("password", "use shares") and M.type_password(x, d) or x for x in went_on]
        done = [self._contact(self._send_all(self._contact(x, d), d), d) for x in typed]
        s, lasting = self._which(number, sentence, done, d)
        self.waited += [] if lasting else [difference]
        return next(was for was, x in zip(states, done) if x is s), s, lasting

    def _goes_on(self, number, states, d):
        """If the person types next in the story, he does it before he synchronises: nobody told him to wait."""
        label = (self.story["steps"][number:] or [("", None)])[0]
        found = [self._offered(x, label) for x in states] if label[0] in ("edit", "delete") and label[1] == d else [None]
        if None in found:
            return states
        self.told_before = number + 1
        new = [x[1] for x in found]
        for x in new:                                       # the same text in each of these states
            self._learn_texts(x)
            self.texts[x.devs[d].unsent[label[2]][0]] = self.texts[new[0].devs[d].unsent[label[2]][0]]
        self._program(_tuple(label), new[0])
        return new

    def _send_all(self, s, d: int):
        """What waits on this device goes out, and it pulls."""
        sent = self._sent(s, d)
        return s if sent is s else self._contact(sent, d)

    def _sent(self, s, d: int):
        """What can go goes out; no reply is heard."""
        for i in range(len(self.world.items)):
            s = M.push(s, d, i) or s
        return s

    def _contact(self, s, d: int):
        """The device asks until it has everything: the model takes the login record and the rows in two steps."""
        while (more := M.contact(s, d)) and more != s:
            s = more
        return s

    def _which(self, number, sentence, states, d, says=True):
        """The first of these states of the model whose picture fits, or the one that comes nearest and what differs."""
        real = {**self.program.server_picture(), **(self.program.device_picture(d, says) if d is not None else {})}
        found = [(s, {what: (model.get(what), real.get(what)) for what in {**real, **model} if model.get(what) != real.get(what)})
                 for s, model in ((s, self._model(s, d, says)) for s in states)]
        s, differs = min(found, key=lambda x: len(x[1]))
        return s, next((Difference(number, sentence, what, *values) for what, values in differs.items()), None)

    def _program(self, label, new, lose=None) -> None:
        kind, *args = label
        self.line.sent, self.line.lose, self.line.pulled, self.program.said = 0, lose, False, ""
        d = args[0] if args else None
        if kind in ("edit", "delete"):
            self.program.text = self.texts[new.devs[d].unsent[args[1]][0]]
        if kind in ("password", "join", "use shares"):
            self.program.new_password = self._password(new.truth.pws[M.person(d)])
        self.program.do(kind, *[a for a in args if a is not None])
        self.line.lose = None

    def _model(self, s, d, says=True) -> dict:
        return {**self.server_picture(s), **(self.device_picture(s, d, says) if d is not None else {})}

    def _all_equal(self, number, sentence, s) -> Difference | None:
        for d in range(len(self.world.devices)):
            if (difference := self._which(number, sentence, [s], d)[1]):
                return difference
        return None


def _which_keys(number: int) -> str:
    return f"number {number}" if number else P.NOTHING


def alike(one: Difference | None, other: Difference | None) -> bool:
    return bool(one and other) and (one.sentence, one.what) == (other.sentence, other.what)


def _tuple(label):
    return tuple(_tuple(x) if isinstance(x, list) else x for x in label)
