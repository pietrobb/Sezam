"""The simplified rules of Sezam (RULES.md) as a small complete model.

One function per message of the specification. Every function takes a state and
gives back the next state, or None if the message is refused or makes no sense
now. A refused or lost message changes nothing (G1), and a device learns only by
pulling (G2). So "the server took it, the reply was lost, the device crashed" is
simply: the message without the pull after it. No event of its own is needed.

A function that stands for a device reads only that device (`D`) and the
server's answer (`db`). What only the reader of the model may know (what the
admin really decided, who ever held a key) is in `truth` and `holders`; it is
read by the checks at the end and by the *people* (a person knows whom he
removed), never by a program.

`rule(...)` asks a switch. Its default is the rule of the specification; the
other values are another possible reading, a rule that was given up, or a
mistake put in on purpose. README.md lists them.
"""
from functools import lru_cache
from typing import NamedTuple

ANNA, BORIS, CAROL = 0, 1, 2
NAMES = ("Anna", "Boris", "Carol")
F, G = "F", "G"                   # the shared folders ("areas"); a number as a place = that person's private area
AREA_NAMES = {F: "Finance", G: "Office"}

# ---------------------------------------------------------------- the world

DEFAULT_RULES = dict(
    # first value = the rule of the specification. The four at the end marked PROPOSED are not in its text of
    # 27 December: word for word it breaks there (MODEL.md, section 3)
    numbers="time",               # a number is the time, or one more than the last | "one more": only one more
    start_rights="own log",       # people, keys and rights in a start: from this device's own log, held back by every other
                                  # | "handed-in logs": also given by a longer log somebody handed in
    start_rows="newest",          # in a start the newer copy is ticked in advance | "server": the server's copy is
    writers="checked",            # who may write is judged by this device's own knowledge | "server": by the server's log
    ask_whom="my admin",          # a start my admin did not sign: ask him | "the maker": compare the maker's fingerprint
    file_logins="taken",          # the server takes newer login records from the information file | "not taken"
    shares="on the device",       # printed shares open the login record on the device | "on the server": not while it waits
    rights_shown="yes",           # the admin sees which folders a tick gives | "no"
    pretick="newer here",         # own private rows ticked in advance | "own": all | "lacking": only what the server lacks
    keep_creator="yes",           # a returned row keeps its creator | "no": whoever returns it becomes the creator
    list_rows="all",              # what differs, except where the server knows my last commit and has the newer text
                                  # | "unsent only": if it knows my last commit, only unsent edits
    unreadable="conflict",        # an unsent edit on a row that does not open there | "silent"
    old_copies="all",             # | "one": only one saved copy has a name
    save="at switch",             # | "before download": edits typed during the download are not in the copy
    download_older="no",          # | "yes": "download again" from Settings takes any log
    own_earlier="follows",        # | "conflict": an edit made on one's own sent, unconfirmed edit
    team_change_on="last pull",   # a new-key block is made from the rows of the last pull | "server's rows": unseen ones too
    no_admin_left="a member",     # with the code any member may make a start; all others ask the admin | "stuck"
    base="any",                   # a start continues any known log that names this person as admin | "own only"
    loss_proof="continuation",    # | "any record": every record it lacks, also one from before a start
    own_copy="counts",            # in a start the copy the admin's device holds is valid | "by the new log": the old sentence
                                  # of section 3, step 4: only if its writer may write there by the log now being signed
    # PROPOSED
    folder_keys="checked",        # the server takes a login record only with every folder key of the one it replaces: the
                                  # device opens that one and takes them along | "as the record has them": the text of
                                  # 27 December: the newer record wins with what is in it
    more_keys="newer",            # of two login records with the same number, the one with more folder keys is the newer: the
                                  # information file and the server take it, and a device gives it back | "same record": they
                                  # count as the same | "new number": a key added gives the record a new number
    late_numbers="taken",         # a number far ahead, from an hour when the server's clock was wrong | "refused": the server
                                  # takes no number later than tomorrow, except one more than the last it has for that thing
    late_ticks="never",           # a copy with such a number is not ticked in advance over another | "like others"
    # mistakes put in on purpose (default = no mistake)
    mistake="")


class Setup(NamedTuple):
    name: str
    devices: tuple                # (name, person, "full" | "page" | "page with rows")
    items: tuple                  # (name, place, creator or None): place is an area or a person
    team: frozenset               # which team changes happen
    losses: frozenset             # restore, put back, put back all, wipe
    budget: dict
    joined: tuple = (2, 2, 2)     # first rights: None = not yet in the team; a number for every area, or a tuple
    lying: bool = False
    look: str = "both"            # which answers to the list are tried
    ticks: str = "usual"          # "any": the admin may also forget to tick somebody, or not look at the rights
    typed_on: tuple = ()          # devices that type (empty = all)
    concerns: tuple = (0, 1, 2)   # persons the admin removes, lowers, shares with
    areas: tuple = (F,)
    moves: tuple = ()             # (item, item): the text of the first may be moved to the place of the second
    empty: tuple = ()             # items that do not exist yet


W: Setup = None
R: dict = dict(DEFAULT_RULES)
AREA = OWNER = CREATOR = ()
NO_RIGHT = ALL = NO_KEYS = ()


def configure(setup, **rules):
    global W, R, AREA, OWNER, CREATOR, NO_RIGHT, ALL, NO_KEYS
    W = setup
    unknown = set(rules) - set(DEFAULT_RULES)
    assert not unknown, unknown
    R = dict(DEFAULT_RULES, **rules)
    AREA = tuple(W.areas.index(x[1]) if isinstance(x[1], str) else -1 for x in W.items)
    OWNER = tuple(x[1] if not isinstance(x[1], str) else -1 for x in W.items)
    CREATOR = tuple(x[2] if len(x) > 2 and x[2] is not None else -1 for x in W.items)
    n = len(W.areas)
    NO_RIGHT, ALL, NO_KEYS = (0,) * n, (2,) * n, (0,) * n
    team.cache_clear()


def rule(name):
    return R[name]


def mistake(name):
    return R["mistake"] == name


# ----------------------------------------------------------- what is stored

class Log(NamedTuple):
    """The team log from one start (or the founding) on. `prev` is the log before
    it: a start is a record in the same log, signed by the admin at its end. A
    start nobody could sign so has no `prev`: it is another log."""
    __repr__ = tuple.__repr__
    prev: tuple                   # Log or ()
    n: int                        # start number (0 = founded, not a start)
    admin: int
    uid: int                      # makes this record different from every other
    first: tuple                  # per person (key, rights) or 0
    keys: tuple                   # per area its key, 0 = no such shared folder yet
    recs: tuple                   # (kind, person, argument, new keys per area or (), uid)


class Login(NamedTuple):
    """Login record: opens with the password, holds all own keys, and with them the
    keys of the person's own private folders (one piece). On a device: what it holds."""
    __repr__ = tuple.__repr__
    number: int                   # higher = newer
    pw: int
    keys: tuple
    shares: int                   # 1: made here with the printed shares, which prove it to the server
    own: int                      # bit per item: the key of the private folder it lies in (each has a folder of its own)


class Account(NamedTuple):
    __repr__ = tuple.__repr__
    status: int                   # 0 none, 1 active, 2 blocked
    login: Login                  # or 0
    seal: int = 0                 # only with a mistake: the older password under which his folder keys are still sealed


class Db(NamedTuple):
    """The server's database: exactly what a backup copies."""
    __repr__ = tuple.__repr__
    log: Log
    acc: tuple
    rows: tuple                   # per item (content, key, 1 if nobody can open it, who signed it, creator) or 0
    toks: tuple                   # commits it knows
    head: int                     # its last commit
    wait: int                     # waiting for a start
    code: int                     # the operator printed a code
    ends: tuple                   # log ends handed in
    asks: tuple                   # per person (key, login record) asking to be admitted, or 0
    invited: int                  # bit per person
    opened: tuple                 # (device, log ends it was shown) or 0: a start half way


class Dev(NamedTuple):
    __repr__ = tuple.__repr__
    login: tuple                  # own login record or 0
    keys: tuple                   # every own key ever, newest last
    log: Log
    seen: int                     # last commit seen
    rows: tuple                   # content per item
    shut: tuple                   # per item: the server's version, if it does not open here, or 0
    unsent: tuple                 # per item (content, content it was made from, item it was moved to or from, -1) or 0
    old: tuple                    # per item: contents of saved copies not looked through
    ban: tuple                    # ghost: per area who may not read it, by the newest state this device ever saw
    aside: tuple                  # only for readings and mistakes: copy saved early, a queue


class Truth(NamedTuple):
    """What the people really decided last; losses ignored."""
    __repr__ = tuple.__repr__
    admin: int
    right: tuple                  # per person: -1 not a member, or per area 0 none, 1 read, 2 write
    keys: tuple
    pws: tuple


class State(NamedTuple):
    __repr__ = tuple.__repr__
    db: Db
    file: tuple                   # (log, per person the newest login record, older logs with another first record), or 0
    backups: tuple                # (db, file)
    devs: tuple
    typed: tuple                  # per content (id, number, 1 deleted + 2 somebody decided against it + 4 typed by
                                  # somebody who had no right to + 8 not even in the team + 16 not sent yet
                                  # + 32 chosen by hand in a start + 64 did not open when a start put another copy in its
                                  # place, who may not read it, contents it replaces in view, text it is a copy of or 0)
    holders: tuple                # per folder key (key, bit per person who ever got it)
    truth: Truth
    clock: int                    # last start number given by the server's clock
    left: tuple                   # how many events of each kind may still happen
    fresh: int                    # next unused id (not part of the state's identity)
    forgot: int                   # a password its person has forgotten
    ahead: int = 0                # the server's clock is wrong now, far ahead (1 + number of starts made meanwhile)


KINDS = ("edit", "delete", "team", "keys", "password", "backup", "loss", "file", "spoil", "lost", "command", "stale",
         "move", "seize", "forge", "forget", "again", "clock")
# "command": the operator starts a new start without need. "stale": somebody who is
# no longer the admin makes the start on a device that does not know it. "seize":
# another member makes himself admin with the operator's code. "forge": a former
# admin signs, on the log from before the handover, a right and the handover again.
# "again": "download again" from Settings. "clock": the server's clock is far ahead for a while.


def put(t, i, v):
    return t[:i] + (v,) + t[i + 1:]


def bit(p):
    return 1 << p


def person(d):
    return W.devices[d][1]


def page(d):
    return W.devices[d][2] == "page"


def shared(i):
    return AREA[i] >= 0


# ------------------------------------------------------ reading the team log

class Team(NamedTuple):
    admin: int
    members: tuple                # per person (key, rights per area) or 0
    keys: tuple                   # per area
    removed: int                  # bits: named once, not a member now
    lowered: tuple                # per area, bits: had a right that was taken away
    retired: tuple                # per person: replaced keys
    later: int                    # bits: admitted by a record after the start


@lru_cache(maxsize=1 << 16)
def team(log):
    """Replay: the only source of members, rights, admin and folder keys."""
    members, admin, keys = list(log.first), log.admin, log.keys
    removed = later = 0
    lowered = list(NO_KEYS)
    retired = [()] * 3
    if log.prev:
        old = team(log.prev)
        removed, retired = old.removed, list(old.retired)
        lowered = list(old.lowered)
        for p in range(3):
            m, new = old.members[p], members[p]
            if m and not new:
                removed |= bit(p)
            if new:
                removed &= ~bit(p)
                if m and m[0] != new[0]:
                    retired[p] += (m[0],)
                for a in range(len(keys)):
                    if m and m[1][a] > new[1][a]:
                        lowered[a] |= bit(p)
                    elif m and m[1][a] < new[1][a]:
                        lowered[a] &= ~bit(p)
    for kind, p, arg, new_keys, _uid in log.recs:
        if kind == "was":                                    # only in a shortened log (tidy_logs)
            removed |= arg[0] << p
            retired[p] = arg[2]
            for a in range(len(keys)):
                lowered[a] |= arg[1][a] << p
        elif kind == "add":
            members[p] = arg
            removed &= ~bit(p)
            later |= bit(p)
            for a in range(len(keys)):
                if arg[1][a]:
                    lowered[a] &= ~bit(p)
        elif kind == "remove":
            members[p] = 0
            removed |= bit(p)
        elif kind == "right":
            a, level = arg
            if level < members[p][1][a]:
                lowered[a] |= bit(p)
            else:
                lowered[a] &= ~bit(p)
            members[p] = (members[p][0], put(members[p][1], a, level))
        elif kind == "admin":
            members[admin] = (members[admin][0], ALL)        # Q1: keeps a visible right
            admin = p
            members[p] = (members[p][0], ALL)
        elif kind == "keys":
            retired[p] += (members[p][0],)
            members[p] = (arg, members[p][1])
        if new_keys:
            keys = tuple(n or k for n, k in zip(new_keys, keys))
    return Team(admin, tuple(members), keys, removed, tuple(lowered), tuple(retired), later)


def is_member(log, p):
    return bool(team(log).members[p])


def right(log, p, a):
    m = team(log).members[p]
    return m[1][a] if m else -1


def readers(log, a):
    return sum(bit(p) for p in range(3) if right(log, p, a) >= 1)


def continues(longer, log):
    """Is `log` a beginning of `longer`? (G8)"""
    while longer:
        if longer.uid == log.uid:
            return longer.recs[:len(log.recs)] == log.recs
        longer = longer.prev
    return False


def root(log):
    while log.prev:
        log = log.prev
    return log.uid


def signed_first(log, keys):
    """Did one of these keys sign the first record of this log?"""
    while log.prev:
        log = log.prev
    return log.n > 0 and log.first[log.admin][0] in keys


def size(log):
    n = 0
    while log:
        n, log = n + 1 + len(log.recs), log.prev
    return n


def shows_loss(mine, other):
    """Section 3: does `other` prove that the server lost something? It must be a
    continuation of the server's own log, or a start with a higher number, signed
    by the person who is admin at the end of the server's log."""
    if not mine:
        return False
    admin = team(mine).admin
    if rule("loss_proof") == "any record" and not continues(mine, other):
        return True
    if other != mine and continues(other, mine):
        if other.n > mine.n:
            return True
        return any(kind != "keys" or p == admin for kind, p, _a, _k, _u in other.recs[len(mine.recs):])
    return other.n > mine.n and other.admin == admin and other.first[admin][0] == team(mine).members[admin][0]


# ------------------------------------------------------- helpers of a request

def commit(s, db):
    """One accepted change: one transaction, one commit with a random token."""
    return s._replace(db=db._replace(head=s.fresh, toks=db.toks + (s.fresh,)), fresh=s.fresh + 1)


def with_dev(s, d, D):
    return s._replace(devs=put(s.devs, d, D))


def record(log, kind, p, arg, new_keys, uid):
    return log._replace(recs=log.recs + ((kind, p, arg, new_keys, uid),))


LATER, LATER_START = 40, 50       # numbers from an hour when the clock was ahead; only in worlds where that can happen


def clocked():
    return bool(W.budget.get("clock"))


def the_time(s, numbers):
    """A number the clock gives now: far (2) above all it gave before. A clock that is
    right again gives numbers below those of the wrong hour."""
    if s.ahead:
        return max(int(max(numbers)), LATER - 2) + 2
    return int(max((x for x in numbers if x < LATER), default=0)) + 2


def refused(s, number, last, later=LATER):
    """The old sentence of G6."""
    return rule("late_numbers") == "refused" and not s.ahead and number >= later and number > last + 1


def squeezed(numbers):
    """Only the order matters, whether a number is from the wrong hour, and whether it
    is one more than another."""
    new, before = {}, None
    for x in sorted({int(v) for v in numbers}):
        if x >= LATER and (before is None or before < LATER):
            new[x] = LATER
        else:
            new[x] = 1 if before is None else new[before] + (1 if x == before + 1 else 2)
        before = x
    return {v: new[int(v)] + (v - int(v)) for v in numbers}


def newer_login(a, b):
    """Of two login records: is a newer? One rule for everything: higher number. The key
    of a new private folder is added under the same number: then more keys are newer."""
    return bool(a) and (not b or a.number > b.number or rule("more_keys") != "same record" and a.number == b.number
                        and a.pw == b.pw and bool(a.own & ~b.own) and not b.own & ~a.own)


def write_file(s):
    """The information file, after each team, key or password change and each new
    private folder: the whole log and the newest login record of each account. It never takes an older one, and
    it only grows: a log with another first record stands beside the one before."""
    if mistake("no file") or W.lying:
        return s
    others = ()
    logins = [a.login for a in s.db.acc]
    if s.file:
        logins = [f if newer_login(f, a) else a for a, f in zip(logins, s.file[1])]
        others = tuple(k for k in (s.file[0],) + s.file[2] if root(k) != root(s.db.log))
    return s._replace(file=(s.db.log, tuple(logins), others))


def with_logins_of_file(db, file):
    """When it starts up, the server takes from the file each login record that is
    newer than its own; an empty database also takes the log."""
    if not file or rule("file_logins") != "taken":
        return db
    if not db.log:
        t = team(file[0])
        db = db._replace(log=file[0], wait=1, code=1, acc=tuple(
            stored(Account(1 if t.members[p] else 2 if L or t.removed & bit(p) else 0, 0), L) if L else
            Account(1 if t.members[p] else 2 if t.removed & bit(p) else 0, 0) for p, L in enumerate(file[1])))
    for p, f in enumerate(file[1]):
        if newer_login(f, db.acc[p].login):
            db = with_login(db, p, f)
    return db


def with_login(db, p, login, sealed_again=False):
    """The server takes a login record, with the folder keys in it. It ends an open
    request of that person: the request was made on the record before (else the old
    password comes back)."""
    asks = db.asks if mistake("the request stays") else put(db.asks, p, 0)
    return db._replace(acc=put(db.acc, p, stored(db.acc[p], login, sealed_again)), asks=asks)


def stored(a, login, sealed_again=False):
    """The account with this login record. With the mistake "login record alone" the
    folder keys are rows of the database that stay as they are, except where the
    request itself seals them again (password change, new keys)."""
    if not mistake("login record alone") or sealed_again:
        return a._replace(login=login, seal=0)
    if not a.login:
        return a._replace(login=login._replace(own=0), seal=0)
    seal = a.seal or a.login.pw
    return a._replace(login=login._replace(own=a.login.own), seal=0 if seal == login.pw else seal)


def grown(s, p, login, before):
    """The number of a login record with the keys of more private folders than before."""
    if login.own == before or rule("more_keys") != "new number":
        return login
    return login._replace(number=next_login_number(s, p, login))


def folder_keys(db, p):
    """The folder keys that open with the login record of this account."""
    a = db.acc[p]
    return a.login.own if a.login and not a.seal else 0


def joined(D, db, p):
    """The login record of the device, with the folder keys of the server's record it
    can open besides its own. Opened once, a key is never deleted."""
    return D.login._replace(own=D.login.own | folder_keys(db, p))


def taken_along(login, db, p, can_open=True):
    """The record that replaces the one of this account, with every folder key the
    server has: the device can open that one (same password, or it was just typed)."""
    L = db.acc[p].login
    if rule("folder_keys") == "checked" and (can_open or L and L.pw == login.pw):
        return login._replace(own=login.own | folder_keys(db, p))
    return login


def has_key(D, i):
    """Can this device open item i? In a shared folder right and key go together (G3)."""
    return shared(i) or bool(D.login and D.login.own >> i & 1)


def opens_here(D, r, i):
    return bool(r) and not r[2] and has_key(D, i)


def next_login_number(s, p, mine=0):
    """The time, or one more than the last number known."""
    known = [s.db.acc[p].login, s.db.asks[p] and s.db.asks[p][1]] + ([s.file[1][p]] if s.file else [])
    last = max([L.number for L in known + [mine] if L], default=0)
    if rule("numbers") == "time":
        known += [b[0].acc[p].login for b in s.backups] + [b[1][1][p] for b in s.backups if b[1]]
        known += [D.login for d, D in enumerate(s.devs) if person(d) == p]
    if clocked():
        return max(the_time(s, [L.number for L in known if L]), last + 1)
    return 1 + max((L.number for L in known if L), default=0)


def writer_ok(log, r, i):
    """May the one who signed this row write there?"""
    if not shared(i) or rule("writers") == "server":
        return True
    return right(log, r[3], AREA[i]) >= 2


def sealed_again(s, texts):
    """G6: a row that is only sealed again gets one more than the number it had, never
    the time. The number belongs to the text here, so its copies elsewhere get it too;
    an unsent edit made from it stays just above it."""
    had = {e[0]: int(e[1]) for e in s.typed if e[0] in texts}
    return s._replace(typed=tuple(
        (e[0], e[1] + 1) + e[2:] if e[0] in had or e[2] & 16 and int(e[1]) in {had.get(c) for c in e[4]} else e
        for e in s.typed))


def new_key_block(s, d, log, new_keys):
    """Everything the server has in these areas, sealed again with the new key and
    signed by the admin. What does not open, or was signed by somebody who may not
    write there, is named and stays as it is (G4)."""
    me, db = person(d), s.db
    rows = tuple(
        (r[0], new_keys[AREA[i]], 0, me, r[4])
        if r and shared(i) and new_keys[AREA[i]] and not r[2] and writer_ok(s.db.log, r, i) else r
        for i, r in enumerate(db.rows))
    holders = s.holders
    for a, k in enumerate(new_keys):
        if k:
            may = readers(log, a)
            if mistake("envelopes not checked"):
                may |= readers(s.db.log, a)
            holders += ((k, may),)
    s = sealed_again(s, {r[0] for r, old in zip(rows, db.rows) if r != old})
    return s, db._replace(rows=rows, log=log), holders


def open_key(s, key, p):
    """An envelope of this folder key for person p."""
    return tuple((k, m | bit(p)) if k == key else (k, m) for k, m in s.holders)


def allow(s, p, a):
    """Ghost: the admin gave p the folder, so p may read all that is in it now or
    on its way there. Not what was taken out before."""
    here = {r[0] for i, r in enumerate(s.db.rows) if r and AREA[i] == a}
    here |= {e[0] for D in s.devs for i, e in enumerate(D.unsent) if e and AREA[i] == a}
    return s._replace(typed=tuple(e[:3] + (e[3] & ~bit(p),) + e[4:] if e[0] in here else e for e in s.typed))


def may_not_read(s, i):
    """Ghost: who, by the admin's real decisions, may not read this item now."""
    if not shared(i):
        return 0
    return sum(bit(q) for q in range(3) if s.truth.right[q] == -1 or s.truth.right[q][AREA[i]] < 1)


def readable_from_now(s, c, i):
    """Ghost: somebody puts this content into the folder now, knowingly."""
    bad = may_not_read(s, i)
    return s._replace(typed=tuple(e[:3] + (e[3] & bad,) + e[4:] if e[0] == c else e for e in s.typed))


# ------------------------------------------------ section 1: state of a device

NEW, LOST, OUT, START, PASSWORD, STEP = (
    "New", "Server lost data", "Not in the team", "Start to accept", "Other password on the server", "In step")
STATES = (NEW, LOST, OUT, START, PASSWORD, STEP)

SENTENCE = {
    NEW: "Sign in, or open an invitation.",
    LOST: "The server lost data. Your admin must make a new start. You can go on reading and editing.",
    OUT: "You are not in the team. Ask to be admitted.",
    START: "Your admin made a new start. Accept it.",
    PASSWORD: "The server has another password of yours. Type that one.",
    STEP: "Everything is synchronised.",
}


def same_login(a, b):
    return bool(a) == bool(b) and (not a or a[1:3] == b[1:3])


def served_older(s, D, db, p):
    """The server shows a row with a lower number than I hold, or another text with
    the same number. Within one start only a lying server can do that."""
    if not W.lying:
        return False
    for i, r in enumerate(db.rows):
        c = D.rows[i]
        if r and c and r[0] != c and may_read(db.log, p, i) and number(s, r[0]) <= number(s, c):
            return True
    return False


def may_give_login(D, L):
    """The device's newer record replaces the server's if the server has none, if
    it has the same password, or if the printed shares prove it. Otherwise the
    person types the password the server knows."""
    return not L or L.pw == D.login.pw or D.login.shares or mistake("old login wins")


def state_of(s, d, db=None):
    """The first line that fits counts. Nothing of this is stored."""
    db = db or s.db
    D = s.devs[d]
    p = person(d)
    if not D.login:
        return NEW
    L = db.acc[p].login
    if newer_login(L, D.login) and L.pw != D.login.pw and not mistake("old login wins"):
        return PASSWORD
    if db.wait or not db.log:
        return LOST
    another = db.log.uid != D.log.uid if mistake("no start number") else db.log.n > D.log.n
    if another:
        return START if is_member(db.log, p) else OUT
    if not continues(db.log, D.log):
        return LOST
    knows = D.seen in db.toks or db.toks[0] == 1             # 1: a liar claims to know every commit
    if not knows and not mistake("no token check"):
        return LOST
    if served_older(s, D, db, p):
        return LOST
    me = team(db.log).members[p]
    if not me:
        return OUT
    if not same_login(L, D.login) and newer_login(D.login, L) and not may_give_login(D, L):
        return PASSWORD
    if me[0] not in D.keys and not (newer_login(L, D.login) and me[0] in L.keys):
        return OUT
    return STEP


def may_read(log, p, i):
    return OWNER[i] == p or (shared(i) and right(log, p, AREA[i]) >= 1)


def may_write(log, p, i):
    return OWNER[i] == p or (shared(i) and right(log, p, AREA[i]) >= 2)


def may_change(log, p, i, r):
    """Write in the folder, and for an item only its creator may edit: be him, or
    the admin. A missing row may be brought back by everybody who writes there."""
    if not may_write(log, p, i):
        return False
    return CREATOR[i] < 0 or not r or r[4] == p or team(log).admin == p


def number(s, c):
    for e in s.typed:
        if e[0] == c:
            return e[1]
    return 0


def is_deleted(s, c):
    for e in s.typed:
        if e[0] == c:
            return e[2] & 1
    return 0


def give_number(s, c, after):
    """The number a text gets when it is sent for the first time: the time, or one
    more than the last one known. A text that comes back from the list keeps the
    number it had, unless the server has a higher one (then somebody chose the older
    text, and that is a new edit)."""
    sent = any(e[0] == c and not e[2] & 16 for e in s.typed)
    if sent and rule("numbers") == "time" and number(s, c) > max(number(s, x) for x in after):
        return s
    if clocked():
        v = max(the_time(s, [e[1] for e in s.typed]), int(max(number(s, x) for x in after)) + 1)
    elif W.lying or rule("numbers") != "time":
        v = int(max(number(s, x) for x in after)) + 1
        v = max(v, int(number(s, c) + 0.5))
    else:
        v = 1 + int(max(e[1] for e in s.typed))
    return s._replace(typed=tuple((e[0], v, e[2] & ~16) + e[3:] if e[0] == c else e for e in s.typed))


def replaces(s, c, older):
    """Was content c typed (or chosen) with `older` in view?"""
    over = {e[0]: e[4] for e in s.typed}
    todo, done = [c], set()
    while todo:
        x = todo.pop()
        if x in done:
            continue
        done.add(x)
        for y in over.get(x, ()):
            if y == older:
                return True
            todo.append(y)
    return False


def all_replaced(s, c):
    """Every content c replaces, directly or not."""
    over = {e[0]: e[4] for e in s.typed}
    todo, done = list(over.get(c, ())), set()
    while todo:
        x = todo.pop()
        if x not in done:
            done.add(x)
            todo.extend(over.get(x, ()))
    return done


def chosen_again(s, c):
    """Whoever dropped c before: now somebody wants it."""
    return s._replace(typed=tuple(e[:2] + (e[2] & ~34,) + e[3:] if e[0] == c else e for e in s.typed))


def chosen_over(s, c, other):
    """A person chose c with `other` in view."""
    return s._replace(typed=tuple(e[:4] + (tuple(sorted(set(e[4]) | {other})),) + e[5:]
                                  if e[0] == c and other and other != c else e for e in s.typed))


def in_conflict(s, d, i):
    D = s.devs[d]
    if not D.unsent[i]:
        return False
    now, r = current(s, d, i), s.db.rows[i]
    if now == D.unsent[i][0] and not (r and not opens_here(D, r, i) if page(d) else D.shut[i]):
        return False                                        # it is my own edit, sent and not confirmed yet
    return now != D.unsent[i][1]


def current(s, d, i):
    """The version of the row the server had at the last pull, open or not."""
    D, r = s.devs[d], s.db.rows[i]
    if page(d):
        return r[0] if r else 0
    return D.shut[i] or D.rows[i]


def locked(s, d):
    """Nobody remembers the password this device opens with."""
    D = s.devs[d]
    return bool(s.forgot and D.login and D.login.pw == s.forgot)


# ------------------------------------------------------------------ messages

def edit(s, d, i, delete=0):
    """Type (or delete) offline. Always possible."""
    D = s.devs[d]
    p = person(d)
    if not D.login or not D.log or locked(s, d) or not may_change(D.log, p, i, s.db.rows[i] if s.db.log else 0):
        return None
    if shared(i) and not team(D.log).keys[AREA[i]]:
        return None                                         # no such shared folder yet
    if page(d):                                             # keeps no rows: it must be open and in step
        if state_of(s, d) != STEP or D.unsent[i]:
            return None
        base = current(s, d, i)
        shut = base if base and not opens_here(D, s.db.rows[i], i) else 0
        view = 0 if shut else base
    else:
        base = D.unsent[i][1] if D.unsent[i] else current(s, d, i)
        if not base and D.old[i]:
            return None                                     # the item is only in the list of the saved copy
        view, shut = D.unsent[i][0] if D.unsent[i] else D.rows[i], D.shut[i]
    if not view and (delete or W.lying):                    # a new item has an id of its own; an honest world needs no
        return None                                         # difference between "new" and "typed again"
    s, c = type_text(s, d, i, base, tuple(sorted({x for x in (view, shut) if x})), delete)
    D = D._replace(unsent=put(D.unsent, i, (c, base, D.unsent[i][2] if D.unsent[i] else -1)))
    if mistake("sealed when typed") and shared(i):
        D = D._replace(aside=put(D.aside or (0,) * len(W.items), i, team(D.log).keys[AREA[i]]))
    return with_dev(s, d, D)


def with_key(D, i):
    """A new private folder, or one whose key is not here: the device makes a key."""
    return D if has_key(D, i) else D._replace(login=D.login._replace(own=D.login.own | bit(i)))


def type_text(s, d, i, base, over, delete=0, copy=0):
    """A new content. Until it is sent it counts as just above what it was made from."""
    p, c = person(d), s.fresh
    r = s.truth.right[p]
    foreign = 0 if OWNER[i] == p or r != -1 and r[AREA[i]] >= 2 else 12 if r == -1 else 4
    v = max([number(s, x) for x in (base,) + over] + [number(s, s.devs[d].rows[i])])
    v = int(v) + 0.5
    if W.lying and s.devs[d].unsent[i]:
        v = max(v, number(s, s.devs[d].unsent[i][0]))
    return s._replace(fresh=c + 1, typed=s.typed + (
        (c, v, delete | foreign | 16, may_not_read(s, i) & ~bit(p), over, copy),)), c


def same_text_again(s, d, i, c, over, in_start=False):
    """Somebody chose this text over a newer one: the same text as a new edit."""
    s, new = type_text(s, d, i, over, tuple(sorted({x for x in (c, over) if x})), is_deleted(s, c), copy=c)
    bad = next(e[3] for e in s.typed if e[0] == c)
    return s._replace(typed=tuple(e[:2] + (e[2] | (32 if in_start else 0), e[3] & bad) + e[4:] if e[0] == new else e
                                  for e in s.typed)), new


def move(s, d, i, j):
    """Move a text to another area: a new row there and a delete mark here, in one
    request. A row never changes its area (G7)."""
    D, p = s.devs[d], person(d)
    if not D.login or not D.log or page(d) or locked(s, d) or D.unsent[i] or D.unsent[j] or D.old[i] or D.old[j]:
        return None
    if not may_change(D.log, p, i, s.db.rows[i] if s.db.log else 0) or not may_write(D.log, p, j) or D.shut[i] or D.shut[j]:
        return None
    if shared(j) and not team(D.log).keys[AREA[j]]:
        return None                                         # no such shared folder yet
    text, there = D.rows[i], D.rows[j]
    if not text or is_deleted(s, text) or there and not is_deleted(s, there):
        return None
    s, mark = type_text(s, d, i, text, (text,), 1)
    s, copy = type_text(s, d, j, there, tuple(sorted({x for x in (text, there) if x})), copy=text)
    D = s.devs[d]
    return with_dev(s, d, D._replace(unsent=put(put(D.unsent, i, (mark, text, j)), j, (copy, there, i))))


def push(s, d, i):
    """Item edit: sealed now, with the current key of the area it was typed in. The
    key of a new private folder goes out with it, into the login record the server has."""
    D, db = s.devs[d], s.db
    if not D.unsent[i] or locked(s, d):
        return None
    if state_of(s, d) != STEP:
        if not (mistake("writes while waiting") and db.log and D.log.n == db.log.n and continues(db.log, D.log)
                and db.wait and D.login and D.seen in db.toks):
            return None
    j = D.unsent[i][2]
    both = (i,)
    if j >= 0 and D.unsent[j] and D.unsent[j][2] == i:      # a move goes in one request
        both = (i, j)
    rows, new_folder = db.rows, False
    for k in both:
        s = seal(s, d, k)
        if s is None:
            return None
        rows, s = s[0], s[1]._replace(db=s[1].db._replace(rows=s[0]))
        if not shared(k):
            a = db.acc[person(d)]
            if not (a.login and a.login.own >> k & 1):
                if not same_login(D.login, a.login):
                    return None                             # it belongs to the login record: that one goes first
                new_folder = True
            s = with_dev(s, d, with_key(s.devs[d], k))
            login = grown(s, person(d), a.login._replace(own=a.login.own | bit(k)), a.login.own)
            if login.number != a.login.number:
                s = with_dev(s, d, s.devs[d]._replace(login=s.devs[d].login._replace(number=login.number)))
            db = db._replace(acc=put(db.acc, person(d), a._replace(login=login)))
    s = commit(s._replace(db=db), db._replace(rows=rows))
    return write_file(s) if new_folder and rule("more_keys") != "same record" else s


def seal(s, d, i):
    """One row of a request: what this device seals and what the server checks."""
    D, db, p = s.devs[d], s.db, person(d)
    r = db.rows[i]
    if in_conflict(s, d, i) or not may_change(D.log, p, i, r):
        return None
    c, base = D.unsent[i][:2]
    now = r[0] if r else 0
    s = readable_from_now(give_number(s, c, (now, D.rows[i])), c, i)
    key = 0
    if shared(i):
        key = team(D.log).keys[AREA[i]]
        if mistake("the tree decides") and D.aside and D.aside[0] == "lies in":
            key = team(D.log).keys[D.aside[1]]              # "the folder it is in now lies in another shared folder"
        elif mistake("sealed when typed") and D.aside:
            key = D.aside[i]                                # and the server takes any key of the folder
        elif key != team(db.log).keys[AREA[i]]:
            return None                                     # key moved on: pull, seal again
        if not may_change(db.log, p, i, r):
            return None
    if refused(s, number(s, c), number(s, now)):
        return None
    if now != base:
        return None                                         # row changed meanwhile: pull first
    creator = r[4] if r else CREATOR[i] if rule("keep_creator") == "yes" or CREATOR[i] < 0 else p
    return put(db.rows, i, (c, key, 0, p, creator)), s


def contact(s, d):
    """The device asks the server. In step: the newer login record goes to where it
    is missing, else it pulls. Server lost data: it hands in its log end and stops,
    but pulls if the server's state is a later moment of its own history."""
    D, db, p = s.devs[d], s.db, person(d)
    if locked(s, d) or not D.login:
        return None
    L = db.acc[p].login
    if newer_login(L, D.login) and L.pw == D.login.pw:      # it opens with the password in use
        return with_dev(s, d, take_login(D, db, p))
    st = state_of(s, d)
    if st == LOST or (st == START and questions(s, d)):
        if st == LOST and db.log and db.log.n == D.log.n and continues(db.log, D.log) and D.seen in db.toks \
                and D.seen != db.head and is_member(db.log, p):
            return pull(s, d)
        return hand_in(s, d)
    if st != STEP:
        return None
    if newer_login(D.login, L) and may_give_login(D, L):
        if refused(s, D.login.number, L.number if L else 0):
            return None
        return give_login(s, d)
    if D.aside and D.aside[0] == "queue":
        return send_queue(s, d)
    return pull(s, d)


def banned(log):
    """Ghost: per area, whom this log knows as removed or without the right."""
    t = team(log)
    return tuple((t.removed | t.lowered[a]) & ~readers(log, a) for a in range(len(W.areas)))


def take_login(D, db, p):
    """The server's login record becomes the device's; no key is ever deleted."""
    L = db.acc[p].login
    return open_shut(D._replace(login=L._replace(own=D.login.own | folder_keys(db, p)), keys=join_keys(D.keys, L.keys)), db, p)


def open_shut(D, db, p):
    """More folder keys came: a private row that did not open here may open now."""
    for i, r in enumerate(db.rows):
        if OWNER[i] == p and r and r[0] == D.shut[i] and opens_here(D, r, i):
            D = D._replace(rows=put(D.rows, i, r[0]), shut=put(D.shut, i, 0),
                           unsent=put(D.unsent, i, 0) if D.unsent[i] and D.unsent[i][0] == r[0] else D.unsent)
    return D


def pull(s, d):
    """The only way a device learns anything (G2)."""
    D, db, p = s.devs[d], s.db, person(d)
    if D.login.shares and same_login(D.login, db.acc[p].login):
        D = D._replace(login=D.login._replace(shares=0))    # the new password is there
    if db.acc[p].login and db.acc[p].login.pw == D.login.pw:
        D = D._replace(login=joined(D, db, p))              # the keys of folders made on his other devices
    rows, unsent, shut = [], [], []
    for i in range(len(W.items)):
        mine, r = D.rows[i], db.rows[i]
        opens = opens_here(D, r, i) and writer_ok(db.log, r, i)
        if page(d):
            new = 0
        elif not may_read(db.log, p, i):
            new = 0                                         # the right is gone, the folder with it
        elif not opens:
            new = mine                                      # "missing" or not opening: keep the copy held
            if mistake("missing means deleted") and not r:
                new = 0
        elif W.lying and mine and number(s, r[0]) < number(s, mine):
            new = mine
        else:
            new = r[0]
        rows.append(new)
        bad = r[0] if r and not opens and may_read(db.log, p, i) and rule("unreadable") == "conflict" else 0
        shut.append(bad)
        e = D.unsent[i]
        there = r[0] if page(d) and r else new
        if e and there == e[0]:
            e = 0                                           # the pull shows it: no longer unsent
        elif e and there != e[1] and not bad and rule("own_earlier") == "follows" and replaces(s, e[0], there):
            e = (e[0], there, e[2])                         # made on a content he had in view
        unsent.append(e)
    seen = db.head
    if mistake("token of own commits only") and not any(
            a and not b for a, b in zip(D.unsent, unsent)) and D.seen in db.toks:
        seen = D.seen
    return with_dev(s, d, D._replace(
        log=db.log, seen=seen, rows=tuple(rows), shut=tuple(shut), unsent=tuple(unsent), ban=banned(db.log)))


def hand_in(s, d):
    """The log end, as information (G5) and perhaps as proof of a loss. Everybody
    can hand one in, also when the server knows no accounts (empty database)."""
    D, db = s.devs[d], s.db
    ends = add_end(db, D.log)
    wait = db.wait or int(shows_loss(db.log, D.log) and not refused(s, D.log.n, db.log.n, LATER_START))
    if (ends, wait) == (db.ends, db.wait):
        return None
    return s._replace(db=db._replace(ends=ends, wait=wait))


def add_end(db, log):
    known = db.ends + ((db.log,) if db.log else ())
    if not log or any(continues(k, log) for k in known):
        return db.ends
    return tuple(sorted([e for e in db.ends if not continues(log, e)] + [log], key=lambda k: (k.n, k.uid, k.recs)))


def give_login(s, d):
    """The device's newer record replaces the server's. The device can open that one:
    it has the password in use, or the person has just typed the server's."""
    D, db, p = s.devs[d], s.db, person(d)
    login = grown(s, p, taken_along(D.login, db, p), D.login.own)._replace(shares=0)
    s = write_file(commit(s, with_login(db, p, login)))
    return with_dev(s, d, open_shut(D._replace(login=login), db, p))


def type_password(s, d):
    """The person types the password the server has. If the server's record is the
    newer one, the device takes it; if the device's is, that proof lets it replace
    the server's."""
    D, p = s.devs[d], person(d)
    L = s.db.acc[p].login
    if state_of(s, d) != PASSWORD or L.pw == s.forgot:
        return None
    if newer_login(L, D.login):
        return with_dev(s, d, take_login(D, s.db, p))
    return give_login(s, d)


def join_keys(held, given):
    """Never deleted; the newest last."""
    if mistake("old own key deleted"):
        return given[-1:]
    return tuple(k for k in held if k not in given) + given


def has_all_own(D, db, p):
    """The server's check: the request starts from the login record it has, and every
    own key on the server is there."""
    return same_login(D.login, db.acc[p].login) and not folder_keys(db, p) & ~D.login.own


def change_password(s, d):
    D, db, p = s.devs[d], s.db, person(d)
    if state_of(s, d) != STEP or not has_all_own(D, db, p) or locked(s, d):
        return None
    pw = s.fresh
    login = Login(next_login_number(s, p, D.login), pw, D.keys, 0, D.login.own)
    s = commit(s._replace(fresh=pw + 1), with_login(db, p, login, True))
    return write_file(s._replace(truth=s.truth._replace(pws=put(s.truth.pws, p, pw))))


def use_shares(s, d):
    """The admin forgot his password: the printed shares open his login record on
    the device, he types a new one. It goes out with the next contact or with a start."""
    D, db, p = s.devs[d], s.db, person(d)
    if not s.forgot or not D.login:
        return None
    L = db.acc[p].login
    if L and L.pw == s.forgot and D.login.pw != s.forgot and D.log and team(D.log).admin == p and not D.login.shares \
            and newer_login(D.login, L):                    # an old database asks for the forgotten password again
        return with_dev(s, d, D._replace(login=D.login._replace(shares=1)))
    if s.truth.pws[p] != s.forgot or D.login.pw != s.forgot:
        return None
    if not D.log or team(D.log).admin != p:                 # their record is in the log, for the admin only
        return None
    if rule("shares") == "on the server" and state_of(s, d) != STEP:
        return None
    if newer_login(L, D.login):                             # they open the newest record there is
        if L.pw != s.forgot:
            return None
        D = take_login(D, db, p)
    pw = s.fresh
    D = D._replace(login=Login(next_login_number(s, p, D.login), pw, D.keys, 1, D.login.own))
    truth = s.truth._replace(pws=put(s.truth.pws, p, pw))
    return with_dev(s._replace(fresh=pw + 1, truth=truth), d, D)


def entitled(s, d, p=None, areas=()):
    """A team change: device in step, its log is the server's, its person is the
    admin there (or, for his own keys, p himself). For a new folder key it has the
    rows of these folders as they are on the server."""
    D, me = s.devs[d], person(d)
    if state_of(s, d) != STEP or D.log != s.db.log or locked(s, d):
        return False
    if p is not None:
        return me == p and has_all_own(D, s.db, me)
    if team(D.log).admin != me:
        return False
    return rule("team_change_on") != "last pull" or all(
        AREA[i] not in areas or current(s, d, i) == (r[0] if r else 0) for i, r in enumerate(s.db.rows))


def new_keys(s, d):
    """New keys for a person: record, login record and his own envelopes (Q2)."""
    D, db, p = s.devs[d], s.db, person(d)
    if not entitled(s, d, p):
        return None
    g, uid = s.fresh, s.fresh + 1
    login = Login(next_login_number(s, p, D.login), D.login.pw, D.keys + (g,), 0, D.login.own)
    s = commit(s._replace(fresh=uid + 1), with_login(db, p, login, True)._replace(log=record(db.log, "keys", p, g, (), uid)))
    s = s._replace(truth=s.truth._replace(keys=put(s.truth.keys, p, g)))
    if mistake("old own key deleted"):
        s = with_dev(s, d, D._replace(keys=(g,), login=login))
    return write_file(s)


def team_change(s, d, kind, p, arg, areas=(), blocked=None, asks=None):
    """The common part of every change the admin makes: one record, one commit.
    `areas`: the folders that get a new key."""
    db, uid = s.db, s.fresh
    new_keys_ = tuple(uid + 1 + a if a in areas else 0 for a in range(len(W.areas))) if areas else ()
    log = record(db.log, kind, p, arg, new_keys_, uid)
    s = s._replace(fresh=uid + 1 + len(W.areas))
    holders = s.holders
    if areas:
        s, db, holders = new_key_block(s, d, log, new_keys_)
    acc = db.acc
    if blocked is not None:
        acc = put(acc, p, acc[p]._replace(status=2 if blocked else 1))
    db = db._replace(log=log, acc=acc, asks=asks if asks is not None else db.asks)
    return write_file(commit(s._replace(holders=holders), db))


def opened_areas(log, p):
    """The folders person p can open: they get a new key when he goes."""
    t = team(log)
    return tuple(a for a in range(len(W.areas)) if t.keys[a] and t.members[p] and t.members[p][1][a] >= 1)


def remove(s, d, p, waits=False):
    """Remove a member. His sign-ins end; every folder he had gets a new key."""
    if p == person(d) or not s.db.log or not team(s.db.log).members[p]:
        return None
    truth = s.truth._replace(right=put(s.truth.right, p, -1))
    if mistake("removal waits") and waits:
        D = s.devs[d]
        if D.aside or not D.login or team(D.log).admin != person(d) or s.truth.admin != person(d):
            return None
        return with_dev(s, d, D._replace(aside=("queue", "remove", p)))._replace(truth=truth)
    areas = opened_areas(s.db.log, p)
    if not entitled(s, d, areas=areas):
        return None
    if mistake("conflict stops a removal") and any(
            shared(i) and s.devs[d].unsent[i] for i in range(len(W.items))):
        return None
    return team_change(s, d, "remove", p, 0, areas, blocked=True)._replace(truth=truth)


def set_right(s, d, p, a, level, waits=False):
    """Share, raise, lower or take away the right on area a."""
    if p == person(d) or not s.db.log:
        return None
    now = right(s.db.log, p, a)
    before = s.truth.right[p]
    truth = s.truth._replace(right=put(s.truth.right, p, put(before if before != -1 else NO_RIGHT, a, level)))
    if mistake("queue of team changes") and waits:
        D = s.devs[d]
        if D.aside or not D.login or team(D.log).admin != person(d) or s.truth.admin != person(d) or level < 1 \
                or before == -1:
            return None
        return allow(with_dev(s, d, D._replace(aside=("queue", "share", p)))._replace(truth=truth), p, a)
    if now < 0 or now == level or not team(s.db.log).keys[a] or before == -1:
        return None
    lower = level < now
    if not entitled(s, d, areas=(a,) if lower else ()):
        return None
    s = team_change(s, d, "right", p, (a, level), (a,) if lower else ())
    if not lower:
        s = s._replace(holders=open_key(s, team(s.db.log).keys[a], p))
    if level > before[a]:                                   # by the admin's real decisions it is more than before
        s = allow(s, p, a)
    return s._replace(truth=truth)


def share_private(s, d, i, j, p):
    """Share a private folder of mine: a new shared folder with its first key, a
    new row there for each item and a delete mark for the old one, all in one
    request. A row never changes its area (G7)."""
    D, db, me, a = s.devs[d], s.db, person(d), AREA[j]
    if OWNER[i] != me or not shared(j) or p == me or not entitled(s, d) or team(db.log).keys[a] or db.rows[j]:
        return None
    if not is_member(db.log, p) or s.truth.right[p] == -1 or page(d) or D.unsent[i] or current(s, d, i) != (
            db.rows[i][0] if db.rows[i] else 0) or D.shut[i]:
        return None
    text = D.rows[i]
    if not text or is_deleted(s, text):
        return None
    s = s._replace(truth=s.truth._replace(right=put(s.truth.right, p, put(s.truth.right[p], a, 2))))
    s = team_change(s, d, "right", p, (a, 2), (a,))
    s, mark = type_text(s, d, i, text, (text,), 1, copy=text)   # if the server loses the request, the text is here
    s, copy = type_text(s, d, j, 0, (text,), copy=text)
    s = give_number(give_number(s, mark, (text,)), copy, (text,))
    rows = put(put(s.db.rows, i, (mark, 0, 0, me, -1)), j, (copy, team(s.db.log).keys[a], 0, me, CREATOR[j]))
    return s._replace(db=s.db._replace(rows=rows))


def new_folder_key(s, d):
    if not entitled(s, d, areas=(0,)):
        return None
    return team_change(s, d, "key", person(d), 0, (0,))


def hand_over(s, d, q):
    """The role, with every folder key the new admin lacks; the old one keeps a
    visible right (Q1). Exactly one admin after it."""
    if q == person(d) or not s.db.log or not is_member(s.db.log, q) or not entitled(s, d) or s.truth.right[q] == -1:
        return None
    if not s.db.acc[q].login:                               # he could not sign in on a new device
        return None
    s = team_change(s, d, "admin", q, 0)
    for a, k in enumerate(team(s.db.log).keys):
        s = allow(s._replace(holders=open_key(s, k, q)), q, a)
    return s._replace(truth=s.truth._replace(admin=q, right=put(s.truth.right, q, ALL)))


def send_queue(s, d):
    """Only with a mistake: a team change that waited on the device goes out."""
    _, what, p = s.devs[d].aside
    D = s.devs[d]
    if D.log != s.db.log:
        return pull(s, d)
    s = with_dev(s, d, D._replace(aside=()))
    if team(s.db.log).admin != person(d):
        return s
    if what == "remove":
        return team_change(s, d, "remove", p, 0, (0,), blocked=True) if is_member(s.db.log, p) else s
    if right(s.db.log, p, 0) >= 2:
        return s
    kind, arg = ("right", (0, 2)) if is_member(s.db.log, p) else ("add", (s.truth.keys[p], ALL))
    s = team_change(s, d, kind, p, arg, blocked=False)
    return s._replace(holders=open_key(s, team(s.db.log).keys[0], p))


# ---- joining

def invite(s, d, p):
    if s.db.invited & bit(p) or not entitled(s, d) or s.db.acc[p].status == 1 and s.db.acc[p].login:
        return None
    return s._replace(db=s.db._replace(invited=s.db.invited | bit(p)))


def join(s, d):
    """Open an invitation on an empty device: new keys, new login record, ask.
    The link carries the hash of the log's first record."""
    D, db, p = s.devs[d], s.db, person(d)
    if D.login or db.wait or not db.invited & bit(p):
        return None
    g, pw = s.fresh, s.fresh + 1
    login = Login(next_login_number(s, p, D.login), pw, (g,), 0, 0)
    D = D._replace(login=login, keys=(g,), log=db.log._replace(recs=()), seen=db.head)
    s = with_dev(s._replace(fresh=pw + 1), d, D)
    truth = s.truth._replace(keys=put(s.truth.keys, p, g), pws=put(s.truth.pws, p, pw))
    return s._replace(truth=truth, db=db._replace(
        asks=put(db.asks, p, (g, login)), invited=db.invited & ~bit(p)))


def ask(s, d):
    """Ask to be admitted, from a device that has the account's keys."""
    D, db, p = s.devs[d], s.db, person(d)
    if db.wait or not D.login or state_of(s, d) != OUT or locked(s, d):
        return None
    if db.asks[p] or newer_login(db.acc[p].login, D.login):
        return None                                         # asked already; or first take the server's newer record
    if D.keys[-1] in team(db.log).retired[p]:               # a retired key stays retired: new ones
        g = s.fresh
        D = D._replace(keys=D.keys + (g,))
        s = with_dev(s._replace(fresh=g + 1), d, D)
    login = D.login if D.login.keys == D.keys else Login(next_login_number(s, p, D.login), D.login.pw, D.keys, 0, D.login.own)
    return s._replace(db=db._replace(asks=put(db.asks, p, (D.keys[-1], login))))


def admit(s, d, p):
    """The admin compared the fingerprint. Right and key together (G3). He sees
    which rights the person had and ticks those he should have."""
    db = s.db
    if not db.asks[p] or not entitled(s, d, areas=opened_areas(db.log, p)):
        return None
    key, login = db.asks[p]
    before = s.truth.right[p]
    if team(db.log).members[p]:                             # named with other keys: first out, then in
        s = team_change(s, d, "remove", p, 0, opened_areas(db.log, p), blocked=True)
    # if he comes with nothing but new keys, his old private rows open for nobody
    login = grown(s, p, taken_along(login, s.db, p, can_open=False), login.own)
    s = s._replace(db=s.db._replace(acc=put(s.db.acc, p, stored(s.db.acc[p], login))))
    rights = before if before != -1 else tuple(2 if k else 0 for k in team(s.db.log).keys)
    s = team_change(s, d, "add", p, (key, rights), blocked=False, asks=put(db.asks, p, 0))
    for a, k in enumerate(team(s.db.log).keys):
        if rights[a]:
            s = allow(s._replace(holders=open_key(s, k, p)), p, a)
    return s._replace(truth=s.truth._replace(right=put(s.truth.right, p, rights), keys=put(s.truth.keys, p, key)))


def unreadable(D, db, p):
    if rule("unreadable") != "conflict":
        return (0,) * len(W.items)
    return tuple(r[0] if r and (not opens_here(D, r, i) or not writer_ok(db.log, r, i)) and may_read(db.log, p, i) else 0
                 for i, r in enumerate(db.rows))


def readable(D, db, p, i):
    """The content of a row that opens for p and was signed by who may write there."""
    r = db.rows[i]
    return r[0] if opens_here(D, r, i) and may_read(db.log, p, i) and writer_ok(db.log, r, i) else 0


def sign_in(s, d):
    """A new device: name and password, then "download again" with nothing to save."""
    D, db, p = s.devs[d], s.db, person(d)
    a = db.acc[p]
    if D.login or a.status != 1 or not a.login or not db.log:
        return None
    if a.login.pw == s.forgot and team(db.log).admin != p:  # the printed shares sign the admin in, too
        return None
    D = D._replace(login=a.login._replace(own=folder_keys(db, p)), keys=a.login.keys, log=db.log, seen=db.head)
    rows = tuple(0 if page(d) else readable(D, db, p, i) for i in range(len(W.items)))
    return with_dev(s, d, D._replace(rows=rows, shut=unreadable(D, db, p), ban=banned(db.log)))


# ------------------------------------------------- section 3: after a loss

def elsewhere(s, d, ends=None):
    """Logs known from elsewhere: handed in, the server's own, the file. Only those
    with a first record this device knows or this person signed himself, and not
    those that are only an older copy of its own."""
    mine = s.devs[d].log
    logs = list(s.db.ends if ends is None else ends) + ([s.db.log] if s.db.log else []) + (
        [s.file[0], *s.file[2]] if s.file else [])
    return [k for k in logs if k and (root(k) == root(mine) or signed_first(k, s.devs[d].keys)) and not continues(mine, k)]


def base_log(s, d):
    """The log a start of this device continues: the longest one known here that ends
    with this person as the admin, with a key he has; one that continues his own
    before any other. Signed handovers prove who the admin is, wherever they come
    from. None: he cannot sign as admin."""
    D, p = s.devs[d], person(d)
    good = [k for k in [D.log] + elsewhere(s, d) if team(k).admin == p and team(k).members[p][0] in D.keys]
    if rule("base") == "own only":
        good = [k for k in good if continues(k, D.log)]
    return max(good, key=lambda k: (continues(k, D.log), k.n, size(k), k.uid)) if good else None


def may_start(s, d):
    """The operator's code is the permission; the signature decides who follows."""
    D = s.devs[d]
    if not D.login or not D.log or page(d) or locked(s, d):
        return False
    if base_log(s, d) is not None:
        return True
    return rule("no_admin_left") != "stuck" and hopeless(s) and is_member(D.log, person(d))


def may_tick(s, d, q, ends=None):
    """G5: the rights a tick would give. People, keys and rights come only from this
    device's own log as its last pull left it, and only what every other log known
    here gives too."""
    mine = s.devs[d].log
    if rule("start_rights") == "handed-in logs":
        mine = max([mine] + [k for k in elsewhere(s, d, ends) if continues(k, mine)], key=lambda k: (k.n, size(k)))
    m = team(mine).members[q]
    if not m or mistake("changed keys are not ticked") and m[0] != first_keys()[q]:
        return None
    rights = m[1]
    for k in elsewhere(s, d, ends):
        if continues(mine, k):
            continue
        other = team(k).members[q]
        if not other or other[0] != m[0]:
            return None
        rights = tuple(map(min, rights, other[1]))
    return rights


def command(s):
    """The operator prints a code (`new-start`)."""
    if s.db.wait and s.db.code:
        return None
    return s._replace(db=s.db._replace(wait=1, code=1, invited=0, opened=0))


def with_newest_login(s, d):
    """A newer login record of the server that opens with the password in use is taken
    before anything else."""
    p, D = person(d), s.devs[d]
    L = s.db.acc[p].login
    return with_dev(s, d, take_login(D, s.db, p)) if newer_login(L, D.login) and L.pw == D.login.pw else s


def open_start(s, d):
    """The code opens a start on one device. It hands in its own log end first.
    Another device's half-made start is thrown away."""
    db = s.db
    if mistake("no operator code"):
        if not db.log or state_of(s, d) == NEW:
            return None
    elif not db.wait or not db.code:
        return None
    if not may_start(s, d) or state_of(s, d) == PASSWORD:   # first the newer password, else the start brings the old one
        return None
    s = with_newest_login(s, d)
    ends = add_end(db, s.devs[d].log)
    if s.file:                                              # what the file knows is kept with the handed-in ends
        for k in (s.file[0], *s.file[2]):
            ends = add_end(db._replace(ends=ends), k)
    opened = (d, ends if mistake("newer information ignored") else 0)
    if db.opened and db.opened[0] == d:
        return None
    return s._replace(db=db._replace(ends=ends, opened=opened))


def start_choices(s, d, new):
    """The list of a start: per row (what is ticked in advance, the other copy).
    A copy counts if it opens and its writer may write there in the new list; of
    those the one with the higher number is ticked in advance. The other one is
    shown, with date and writer. His unsent edits are not in it: they come in the
    list of his own "download again", as on every device."""
    D, db, out = s.devs[d], s.db, []
    for i, r in enumerate(db.rows):
        if not shared(i) or not new.keys[AREA[i]]:
            out.append((0, 0))
            continue
        there = r[0] if r and not r[2] else 0
        good = there and writer_ok(new if rule("writers") == "checked" else db.log or new, r, i)
        mine = D.rows[i]
        if rule("own_copy") != "counts" and mine == there and there and not good:
            out.append((0, there))
        elif mine == there:
            out.append((there, 0))
        elif not good:
            out.append((mine, there))
        elif not mine:
            out.append((there, 0))
        elif rule("start_rows") == "server" or number(s, there) >= number(s, mine):
            out.append((there, mine))
        else:
            out.append((mine, there))
    return out


def new_log(s, d, ticked):
    """The start record: number, admin, the people ticked with their rights, a new
    key for every shared folder. Continues the log that proves who the admin is."""
    D, p = s.devs[d], person(d)
    base = base_log(s, d)
    logs = [D.log] + elsewhere(s, d)
    n = s.clock + 1
    if clocked():
        last = max(k.n for k in logs)                       # one more than the last number known, or the time
        n = max(LATER_START + 10 * (s.ahead - 1) if s.ahead else n, last + 1 if last >= LATER_START else 0)
    if mistake("no start number"):
        n = 1
    first = [0, 0, 0]
    first[p] = (D.keys[-1], ALL)
    for q, rights in ticked:
        key = team(D.log).members[q]
        if not key and rule("start_rights") == "handed-in logs":
            key = next(team(k).members[q] for k in elsewhere(s, d) if team(k).members[q])
        first[q] = (key[0], rights)
    there = [any(team(k).keys[a] for k in logs) for a in range(len(W.areas))]
    keys = tuple(s.fresh + a if there[a] else 0 for a in range(len(W.areas)))
    uid = s.fresh + len(W.areas)
    return Log(base or (), n, p, uid, tuple(first), keys, ()), uid + 1


def finish_start(s, d, ticked, usual, by_force=False):
    """The new start, one transaction. `ticked`: (person, rights). `usual`: the admin
    leaves the ticks on the items as they are; otherwise he changes each."""
    D, db, p = s.devs[d], s.db, person(d)
    if not by_force and (not db.opened or db.opened[0] != d or not may_start(s, d) or state_of(s, d) == PASSWORD):
        return None                                         # a start never brings an older login record
    if mistake("the shared folder hangs in the founder's folder") and any(
            OWNER[i] == ANNA and not db.rows[i] and p != ANNA for i in range(len(W.items))):
        return None
    s = with_newest_login(s, d)
    D = s.devs[d]
    log, fresh = new_log(s, d, ticked)
    if refused(s, log.n, max([k.n for k in (db.log, *db.ends) if k], default=0), LATER_START) or refused(
            s, D.login.number, db.acc[p].login.number if db.acc[p].login else 0):
        return None
    choices_ = start_choices(s, d, log)
    s = s._replace(fresh=fresh)
    rows, decided, again, closed = [], set(), set(), {r[0] for r in db.rows if r and r[2]}
    s = s._replace(typed=tuple(e[:2] + (e[2] | 64,) + e[3:] if e[0] in closed else e for e in s.typed))
    for i, (pick, other) in enumerate(choices_):
        r = db.rows[i]
        if not shared(i):
            rows.append(r)
            continue
        if other and not usual:                             # chosen by hand: a new edit, with the other one in view
            decided |= {pick, other}
            s, pick = same_text_again(s, d, i, other, pick, in_start=True)
            s = readable_from_now(give_number(s, pick, (pick, other)), pick, i)
        else:
            again.add(pick)
        if pick and refused(s, number(s, pick), number(s, r[0]) if r else 0):
            return None
        if r and not r[2] and r[0] != pick:
            decided.add(r[0])                               # shown to the admin, and he signed without it
        creator = r[4] if r else CREATOR[i] if rule("keep_creator") == "yes" or CREATOR[i] < 0 else p
        rows.append((pick, log.keys[AREA[i]], 0, p, creator) if pick else 0)
    s = sealed_again(s, again)
    named = set()
    for k in elsewhere(s, d) + [D.log]:
        t = team(k)
        named |= {q for q in range(3) if t.members[q] or t.removed & bit(q)}
    acc = []
    for q in range(3):
        a = db.acc[q]
        if log.first[q]:
            a = a._replace(status=1)
        elif q in named or a.status:
            a = a._replace(status=2)
        acc.append(a)
    if acc[p].login:                                        # if it has another password of his, he types that one, too
        D = D._replace(login=grown(s, p, taken_along(
            D.login, s.db, p, acc[p].login.pw != s.forgot or D.login.shares), D.login.own))
    acc[p] = stored(acc[p], D.login._replace(shares=0))
    db = db._replace(log=log, acc=tuple(acc), rows=tuple(rows), wait=0, code=0, ends=(), asks=(0, 0, 0),
                     invited=0, opened=0)
    holders = s.holders + tuple((k, readers(log, a)) for a, k in enumerate(log.keys) if k)
    s = s._replace(clock=max(log.n, s.clock) if log.n < LATER_START else s.clock, holders=holders, ahead=s.ahead and s.ahead + 1)
    if not log.prev and not by_force:
        s = s._replace(truth=s.truth._replace(admin=p, right=put(s.truth.right, p, ALL)))   # the people agreed on him
    s = with_dev(s, d, D._replace(login=D.login._replace(shares=0)))
    return write_file(commit(s, db)), decided


def seize(s, d):
    """A member who is not the admin uses the operator's code: a start in his own
    name, with everybody his log knows."""
    p, D = person(d), s.devs[d]
    if p == s.truth.admin or not D.login or not D.log or page(d) or not s.db.wait or not s.db.code:
        return None
    ticked = tuple((q, team(D.log).members[q][1]) for q in range(3) if q != p and team(D.log).members[q])
    fake = s._replace(devs=put(s.devs, d, D._replace(log=D.log)))
    made = finish_start(fake, d, ticked, True, by_force=True)
    if made is None:
        return None
    s, decided = made
    if s.db.log.prev:
        return None                                         # he is the admin by his log: not this story
    return s, decided


def forge(s, d, q):
    """A former admin signs, with his old key and on the log from before the
    handover, a right for q and then the handover again, and hands it in. If the
    server runs on that log, he does it there."""
    p, D = person(d), s.devs[d]
    if p == s.truth.admin or not D.login or q == p:
        return None
    logs = [k for k in (s.db.log,) + tuple(b[0].log for b in s.backups) if k and team(k).admin == p]
    if not logs:
        return None
    k = max(logs, key=lambda k: (k.n, len(k.recs)))
    m = team(k).members
    if not m[q] or m[q][1][0] >= 2 or not m[s.truth.admin]:
        return None
    log = record(record(k, "right", q, (0, 2), (), s.fresh), "admin", s.truth.admin, 0, (), s.fresh + 1)
    s = s._replace(fresh=s.fresh + 2)
    if s.db.log == k and not s.db.wait:
        s = commit(s._replace(holders=open_key(s, team(k).keys[0], q)), s.db._replace(log=log))
        return write_file(s)
    return s._replace(db=s.db._replace(ends=add_end(s.db, log)))


def questions(s, d):
    """R8: persons whom this device's log knows as removed, lowered or with newer
    keys, while the new start still has them as before."""
    return () if mistake("no R8") else known_better(s, d)


def known_better(s, d):
    D, p = s.devs[d], person(d)
    if not s.db.log or not D.log or continues(s.db.log, D.log):
        return ()
    old, new = team(D.log), team(s.db.log)
    out = []
    for q in range(3):
        m = new.members[q]
        if not m or q == p:                                 # one's own changed keys are no question to the admin
            continue
        if new.later & bit(q):
            continue                                        # admitted after the start, knowingly
        if old.removed & bit(q) or m[0] in old.retired[q]:
            out.append(q)
        elif old.members[q] and any(old.lowered[a] & bit(q) and m[1][a] > old.members[q][1][a]
                                    for a in range(len(W.areas))):
            out.append(q)
    return tuple(out)


def one_click(s, d):
    """R6: the start continues my log; or it is signed by the admin my log names, by
    somebody to whom he handed the role on in records the log brings along, or by myself."""
    mine, new = s.devs[d].log, s.db.log
    if continues(new, mine) or new.n > mine.n and new.admin == person(d) and new.first[new.admin][0] in s.devs[d].keys:
        return True
    if root(new) != root(mine):
        return False
    t = team(mine)
    boss = (t.admin, t.members[t.admin][0])
    if (new.admin, new.first[new.admin][0]) == boss:
        return True
    fork = new                                              # where my log and the new one part
    while not continues(mine, fork._replace(recs=())):
        fork = fork.prev
    n = 0
    for a in range(len(fork.recs) + 1):
        if continues(mine, fork._replace(recs=fork.recs[:a])):
            n = a
    t = team(fork._replace(recs=fork.recs[:n]))
    return (t.admin, t.members[t.admin][0]) == boss


def admin_confirms(s):
    """The person who is the admin by my log is asked. He knows whether he gave the
    role away, and to whom; so in the end the real admin answers: yes, if he made
    the start himself, or the log after it names him."""
    if rule("ask_whom") == "the maker":
        return True                                         # the maker's fingerprint is his own, of course it matches
    return s.truth.admin in (s.db.log.admin, team(s.db.log).admin)


def accept(s, d):
    """Accept a start, then "download again". Without the one click the person asks
    the admin his own log names. An open question (R8) waits until the admin says
    that the person belongs to the team."""
    if state_of(s, d) != START or locked(s, d):
        return None
    if not one_click(s, d) and not admin_confirms(s):
        return None
    for q in questions(s, d):
        now = team(s.db.log).members[q][1]
        if s.truth.right[q] == -1 or any(map(int.__lt__, s.truth.right[q], now)):
            return None
    return download_again(s, d)


def newer_here(s, c, now, opens=True):
    """Is my copy newer than the server's? Higher number, or the server has none.
    The number of a row that does not open can be read too: there mine is the better one."""
    if not now:
        return not is_deleted(s, c)
    return number(s, c) > number(s, now) or not opens and number(s, c) == number(s, now)


def to_list(s, d, i, there, closed=0):
    """Step 4 of "download again": which contents of this row go into the list?
    Newest first. Everything that differs, except where the server knows my last
    commit and has the newer text. `closed`: the server's version, if it does not open."""
    D, db = s.devs[d], s.db
    unsent = D.unsent[i][0] if D.unsent[i] else 0
    if rule("save") == "before download" and state_of(s, d) == START:
        unsent = D.aside[i] if D.aside else 0
    c, out = D.rows[i], []
    if unsent and unsent != there:
        out.append(unsent)
    if not c or c == there or unsent and replaces(s, unsent, c):
        return out
    if not there and not closed and is_deleted(s, c):
        return out                                          # nothing there and nothing here
    knows = D.seen in db.toks or db.toks[0] == 1
    if not knows or rule("list_rows") == "all" and (
            closed or not there or number(s, c) >= number(s, there)):
        out.append(c)
    return out


def download_again(s, d):
    """R5, one local step: the whole vault becomes the saved copy, the account's
    keys and login record stay, everything else comes from the server. Then one
    list of what is here and not (or differently) on the server."""
    D, db, p = s.devs[d], s.db, person(d)
    if db.acc[p].login and db.acc[p].login.pw == D.login.pw:
        D = D._replace(login=joined(D, db, p))
    rows, old = [], []
    for i in range(len(W.items)):
        there = readable(D, db, p, i)
        rows.append(0 if page(d) else there)
        mine = [] if rule("old_copies") == "one" else list(D.old[i])
        closed = db.rows[i][0] if db.rows[i] and not there and may_read(db.log, p, i) else 0
        mine += to_list(s, d, i, there, closed)
        old.append(tuple(dict.fromkeys(mine)))
    ban = banned(db.log)
    if state_of(s, d) != START:                             # ghost: it knew more than it takes now
        ban = tuple(a | b for a, b in zip(ban, D.ban))
    for q in known_better(s, d):
        ban = tuple(b | bit(q) if s.truth.right[q] == -1 or s.truth.right[q][a] < 1 else b for a, b in enumerate(ban))
    return with_dev(s, d, D._replace(
        log=db.log, seen=db.head, rows=tuple(rows), shut=unreadable(D, db, p), unsent=(0,) * len(W.items),
        old=tuple(old), aside=(),
        keys=D.keys[-1:] if mistake("old own key deleted") else D.keys, ban=ban))


def again_from_settings(s, d):
    """ "Download again" without a start: only if the server's log continues mine."""
    D, db = s.devs[d], s.db
    if state_of(s, d) != STEP or locked(s, d) or not (any(D.unsent) or D.seen != db.head or any(D.shut)):
        return None
    return download_again(s, d)


def start_download(s, d):
    """Only for the reading "save, download, switch": the copy is made first."""
    D = s.devs[d]
    if rule("save") != "before download" or state_of(s, d) != START or D.aside:
        return None
    return with_dev(s, d, D._replace(aside=tuple(e[0] if e else 0 for e in D.unsent)))


def look(s, d, i, tick, advance=False):
    """One row of the list. Ticked: it becomes an ordinary edit on the server's
    current version. Not ticked: it stays in the saved copy, the person saw it."""
    D, p = s.devs[d], person(d)
    if not D.old[i] or D.unsent[i] or locked(s, d):
        return None
    c, rest = D.old[i][0], D.old[i][1:]
    D = D._replace(old=put(D.old, i, rest))
    now = current(s, d, i)
    if advance:                                             # the person only pressed OK
        tick = OWNER[i] == p and newer_here(s, c, now, not D.shut[i])
        if clocked() and now and not s.ahead and number(s, c) >= LATER and number(s, c) != number(s, now) \
                and rule("late_ticks") == "never":
            tick = False                                    # later than tomorrow: nobody can tell which one is newer
        if rule("pretick") == "own":
            tick = OWNER[i] == p and not is_deleted(s, now)
        elif rule("pretick") == "lacking":
            tick = OWNER[i] == p and not now
    if c == now and not D.shut[i]:
        return with_dev(s, d, D), set()
    if not tick or not D.log or not may_change(D.log, p, i, s.db.rows[i] if s.db.log else 0):
        return with_dev(s, d, D), {c}                       # ticked without a right: private copy "Recovered"
    s = chosen_again(s, c)
    if newer_here(s, c, now, not D.shut[i]):
        s = s if advance else chosen_over(s, c, now)
    else:
        s, c = same_text_again(s, d, i, c, now)
    return with_dev(readable_from_now(s, c, i), d, D._replace(unsent=put(D.unsent, i, (c, now, -1)))), set()


def resolve(s, d, i, mine):
    """Open conflict: keep mine or theirs, both in view."""
    D = s.devs[d]
    if not in_conflict(s, d, i) or locked(s, d) or page(d) and state_of(s, d) != STEP:
        return None                                         # a page keeps no rows: it sees the conflict only online
    (c, _base, link), now = D.unsent[i], current(s, d, i)
    if mine:
        s = chosen_again(s, c)
        if any(e[0] == c and e[2] & 16 for e in s.typed):   # never sent: it now counts as just above this version
            v = max(number(s, c), int(number(s, now)) + 0.5)
            s = s._replace(typed=tuple((c, v) + e[2:] if e[0] == c else e for e in chosen_over(s, c, now).typed))
        elif newer_here(s, c, now, not D.shut[i]):
            s = chosen_over(s, c, now)
        else:
            s, c = same_text_again(s, d, i, c, now)
        return with_dev(s, d, D._replace(unsent=put(D.unsent, i, (c, now, link)))), set()
    return with_dev(s, d, D._replace(unsent=put(D.unsent, i, 0))), {c}


def right_gone(s, d, i):
    """An edit where I may not write any more: keep it as my private item."""
    D, p = s.devs[d], person(d)
    if not D.unsent[i] or not D.log or locked(s, d) or may_change(D.log, p, i, s.db.rows[i] if s.db.log else 0):
        return None
    return with_dev(s, d, D._replace(unsent=put(D.unsent, i, 0))), {D.unsent[i][0]}


# ------------------------------------------------------------------ failures

def backup(s):
    b = (s.db, s.file)
    if b in s.backups:
        return None
    return s._replace(backups=s.backups + (b,))


def restore(s, j):
    """The operator's command: old database, the newest login records from the
    file, waiting, code printed."""
    db = with_logins_of_file(s.backups[j][0], s.file)
    return s._replace(db=db._replace(wait=1, code=1, ends=(), asks=(0, 0, 0), invited=0, opened=0))


def put_back(s, j, files):
    """A disk image put back without the command, with or without the files beside
    it. At start-up the server compares itself with the information file."""
    db, file = s.backups[j]
    s = s._replace(db=db, file=file if files else s.file)
    db = with_logins_of_file(db, s.file)
    if s.file and db.log and not db.wait and shows_loss(db.log, s.file[0]):
        db = db._replace(wait=1)
    return s._replace(db=db)


def wipe(s):
    """Empty database. The console prints a code (Q3). If the information file is
    there, the empty server takes the log and the login records from it."""
    db = with_logins_of_file(empty_db(), s.file)
    return s._replace(db=db)


def spoil(s, i):
    """A faulty program sends a row again so that it opens for nobody else."""
    r = s.db.rows[i]
    if s.db.wait or not r or r[2] or not any(D.rows[i] == r[0] for D in s.devs):
        return None
    return commit(s, s.db._replace(rows=put(s.db.rows, i, r[:2] + (1,) + r[3:])))


def lose_device(s, d):
    if not s.devs[d].login:
        return None
    return with_dev(s, d, blank_dev())


def forget(s, d):
    """The admin forgets his password."""
    p = person(d)
    if s.forgot or p != s.truth.admin or not s.devs[d].login or s.devs[d].login.pw != s.truth.pws[p]:
        return None
    return s._replace(forgot=s.truth.pws[p])


# --------------------------------------------------------------- first state

def empty_db():
    none = Account(0, 0)
    return Db((), (none,) * 3, (0,) * len(W.items), (0,), 0, 1, 1, (), (0, 0, 0), 0, 0)


def blank_dev():
    none = (0,) * len(W.items)
    return Dev(0, (), (), 0, none, none, none, ((),) * len(W.items), NO_KEYS, ())


def first_keys():
    """Per person the own key at the beginning, 0 if not in the team."""
    return tuple(110 + p if x is not None else 0 for p, x in enumerate(W.joined))


def first_state():
    keys, pws = (110, 111, 112), (120, 121, 122)
    rights = [None if x is None else x if isinstance(x, tuple) else (x,) * len(W.areas) for x in W.joined]
    members = tuple((keys[p], rights[p]) if rights[p] is not None else 0 for p in range(3))
    used = {AREA[i] for i in range(len(W.items)) if shared(i) and (i not in W.empty or "share private" not in W.team)}
    shared_keys = tuple(140 + a if a in used else 0 for a in range(len(W.areas)))
    log = Log((), 0, ANNA, 130, members, shared_keys, ())
    own = [sum(bit(i) for i in range(len(W.items)) if OWNER[i] == p and i not in W.empty) for p in range(3)]
    login = [Login(1, pws[p], (keys[p],), 0, own[p]) if members[p] else 0 for p in range(3)]
    typed, rows = [], []
    for i in range(len(W.items)):
        if i in W.empty:
            rows.append(0)
            continue
        out = sum(bit(p) for p in range(3) if shared(i) and (not members[p] or members[p][1][AREA[i]] < 1))
        typed.append((150 + i, 1, 0, out, (), 0))
        writer = OWNER[i] if not shared(i) else ANNA
        rows.append((150 + i, shared_keys[AREA[i]] if shared(i) else 0, 0, writer, CREATOR[i]))
    acc = tuple(Account(1, login[p]) if members[p] else Account(0, 0) for p in range(3))
    db = Db(log, acc, tuple(rows), (170,), 170, 0, 0, (), (0, 0, 0), 0, 0)
    devs = []
    for d in range(len(W.devices)):
        p = person(d)
        if not members[p]:
            devs.append(blank_dev())
            continue
        mine = tuple(rows[i][0] if rows[i] and not page(d) and may_read(log, p, i) else 0 for i in range(len(W.items)))
        devs.append(blank_dev()._replace(login=login[p], keys=(keys[p],), log=log, seen=170, rows=mine))
    truth = Truth(ANNA, tuple(m[1] if m else -1 for m in members), tuple(k if m else 0 for k, m in zip(keys, members)),
                  tuple(k if m else 0 for k, m in zip(pws, members)))
    s = State(db, 0, (), tuple(devs), tuple(typed), tuple((k, readers(log, a)) for a, k in enumerate(shared_keys) if k),
              truth, 0, tuple(W.budget.get(k, 0) for k in KINDS), 200, 0)
    return write_file(s)


# ------------------------------------------------- all events from one state

def steps(s):
    """Every event that can happen now: (label, next state, contents a person
    decided about with them in view)."""
    out, lie = [], None
    left = dict(zip(KINDS, s.left))

    def add(label, new, spend=None, decided=()):
        if new is None:
            return
        if isinstance(new, tuple) and len(new) == 2 and isinstance(new[0], State):
            new, more = new
            decided = set(decided) | set(more)
        if spend:
            i = KINDS.index(spend)
            new = new._replace(left=put(new.left, i, new.left[i] - 1))
        if decided:                                         # somebody saw it and decided, wherever else it still is
            new = new._replace(typed=tuple(e[:2] + (e[2] | 2,) + e[3:] if e[0] in decided else e for e in new.typed))
        if W.lying:
            new = remember(new, s if lie else None)
        if new == s:
            return
        out.append((label, new, decided))

    n_items = range(len(W.items))
    for lie, v in (lies(s) if W.lying else [(None, s)]):
        for d in range(len(W.devices)):
            for i in n_items:
                add(("push", d, i, lie), push(v, d, i))
            if not W.lying or state_of(v, d) == STEP:       # a liar shows nobody what was handed in
                add(("contact", d, lie), contact(v, d))
            add(("sign in", d, lie), sign_in(v, d))
            add(("accept", d, lie), accept(v, d))
            add(("type password", d, lie), type_password(v, d))
            if W.lying and left["loss"] and lie == ("waits",) and person(d) == s.truth.admin and may_start(v, d):
                # the server claims a loss and the admin believes it
                v2 = v._replace(db=v.db._replace(code=1, opened=(d, 0)))
                for ticked in tick_choices(v2, d):
                    for usual in (True, False):
                        add(("finish start", d, ticked, usual, lie), finish_start(v2, d, ticked, usual), "loss")
    lie = None
    if W.lying:
        for j, (db, _file) in enumerate(s.backups):
            add(("switch", j), s._replace(db=db))
        if left["forge"]:
            for i in n_items:
                add(("forged row", i), forged_row(s, i), "forge")
    for d in range(len(W.devices)):
        p = person(d)
        for i in n_items:
            if left["edit"] and (not W.typed_on or d in W.typed_on):
                add(("edit", d, i), edit(s, d, i), "edit")
                if left["delete"]:
                    add(("delete", d, i), edit(s, d, i, 1), "delete")
            if s.devs[d].old[i]:
                add(("look", d, i, "OK"), look(s, d, i, False, advance=True))
                if W.look == "both":
                    add(("look", d, i, "tick"), look(s, d, i, True))
                    add(("look", d, i, "untick"), look(s, d, i, False))
            if s.devs[d].unsent[i]:
                add(("resolve", d, i, "mine"), resolve(s, d, i, True))
                add(("resolve", d, i, "theirs"), resolve(s, d, i, False))
                add(("right gone", d, i), right_gone(s, d, i))
        if left["move"]:
            for i, j in W.moves:
                add(("move", d, i, j), move(s, d, i, j), "move")
        if left["again"]:
            add(("download again", d), again_from_settings(s, d), "again")
        if left["forget"]:
            add(("forget", d), forget(s, d), "forget")
        if s.forgot:
            add(("use shares", d), use_shares(s, d))
        if left["seize"]:
            add(("seize", d), seize(s, d), "seize")
        if left["forge"] and not W.lying:
            for q in range(3):
                add(("forge", d, q), forge(s, d, q), "forge")
        if mistake("the tree decides") and not s.devs[d].aside and s.devs[d].log and len(W.areas) > 1:
            add(("misplaced", d), with_dev(s, d, s.devs[d]._replace(aside=("lies in", 1))))
        add(("start download", d), start_download(s, d))
        add(("ask", d), ask(s, d))
        add(("join", d), join(s, d))
        steps_team(s, d, left, add)
        if left["keys"]:
            add(("new keys", d), new_keys(s, d), "keys")
        if left["password"]:
            add(("password", d), change_password(s, d), "password")
        if left["lost"]:
            D = s.devs[d]
            add(("lose device", d), lose_device(s, d), "lost",
                {c for c in D.rows} | {e[0] for e in D.unsent if e} | {c for o in D.old for c in o})
        if rule("download_older") == "yes" and state_of(s, d) == LOST and s.db.log and is_member(s.db.log, p):
            add(("download again", d), download_again(s, d))
        # the start
        stale = p != s.truth.admin and any(                  # he knows that he handed the role over
            person(e) == s.truth.admin and (may_start(s, e) or sign_in(s, e)) for e in range(len(W.devices)))
        if stale and not left["stale"] or W.lying:
            continue
        add(("open start", d), open_start(s, d))
        if s.db.opened and s.db.opened[0] == d and may_start(s, d):
            for ticked in tick_choices(s, d):
                log = new_log(s, d, ticked)[0]
                differs = any(other for _, other in start_choices(s, d, log)) and W.look == "both"
                for usual in ((True, False) if differs else (True,)):
                    add(("finish start", d, ticked, usual), finish_start(s, d, ticked, usual), "stale" if stale else None)
    # the operator and the failures
    if left["clock"] and not s.ahead:
        add(("clock ahead",), s._replace(ahead=1), "clock")
    if s.ahead:
        add(("clock right",), s._replace(ahead=0))
    if s.db.wait and not s.db.code:
        add(("command",), command(s))
    elif not s.db.wait:
        if left["command"]:
            add(("command",), command(s), "command")
        elif asks_for_start(s):
            add(("command",), command(s))
    if left["backup"]:
        add(("backup",), backup(s), "backup")
    if left["loss"]:
        for j in range(len(s.backups)):
            if "restore" in W.losses:
                add(("restore", j), restore(s, j), "loss")
            if "put back" in W.losses:
                add(("put back", j), put_back(s, j, False), "loss")
            if "put back all" in W.losses:
                add(("put back all", j), put_back(s, j, True), "loss")
        if "wipe" in W.losses:
            add(("wipe",), wipe(s), "loss")
    if left["file"] and s.file:
        add(("lose file",), s._replace(file=0), "file")
    if left["spoil"]:
        for i in n_items:
            add(("spoil", i), spoil(s, i), "spoil")
    return out


def steps_team(s, d, left, add):
    """What an admin does: new decisions, and repeating what a loss undid."""
    p, areas = person(d), range(len(W.areas))
    for q in range(3):
        if q == p:
            continue
        decides = left["team"] and s.truth.admin == p       # a new decision; a former admin knows that he is not
        if decides and "hand over" in W.team and any(person(e) == q for e in range(len(W.devices))):
            add(("hand over", d, q), hand_over(s, d, q), "team")
        again = left["team"] or not W.lying                 # a liar could make him repeat it for ever
        if again and s.db.log and s.truth.admin == q and team(s.db.log).admin == p:
            add(("hand over", d, q), hand_over(s, d, q), "team" if W.lying else None)
        if decides and q in W.concerns:
            if "remove" in W.team:
                add(("remove", d, q), remove(s, d, q), "team")
                if mistake("removal waits"):
                    add(("remove waits", d, q), remove(s, d, q, waits=True), "team")
            for a in areas:
                if "take right" in W.team:
                    add(("take right", d, q, a), set_right(s, d, q, a, 0), "team")
                if "read only" in W.team:
                    add(("read only", d, q, a), set_right(s, d, q, a, 1), "team")
                if "share" in W.team:
                    add(("share", d, q, a), set_right(s, d, q, a, 2), "team")
            if "share private" in W.team:
                for i, j in W.moves:
                    if OWNER[i] == p and shared(j):
                        add(("share private", d, q, i, j), share_private(s, d, i, j, q), "team")
            if mistake("queue of team changes") and "share" in W.team:
                add(("share waits", d, q), set_right(s, d, q, 0, 2, waits=True), "team")
            if "admit" in W.team:
                if any(person(e) == q and not s.devs[e].login for e in range(len(W.devices))):
                    add(("invite", d, q), invite(s, d, q))
                add(("admit", d, q), admit(s, d, q), "team")
        if again and s.db.log and is_member(s.db.log, q):
            now = team(s.db.log).members[q][1]
            if s.truth.right[q] == -1:
                add(("remove again", d, q), remove(s, d, q), "team" if W.lying else None)
            else:
                for a in areas:
                    if s.truth.right[q][a] < now[a]:
                        add(("lower again", d, q, a), set_right(s, d, q, a, s.truth.right[q][a]), "team" if W.lying else None)
        if s.db.asks[q] and s.truth.right[q] != -1:
            add(("admit back", d, q), admit(s, d, q))
    if left["team"] and "new key" in W.team and s.truth.admin == p:
        add(("new folder key", d), new_folder_key(s, d), "team")


def tick_choices(s, d):
    """Whom the admin ticks, with which rights: everybody with everything the screen
    offers, or only those who belong to the team by his own decision and with no
    more than he gave them (the screen shows both); in some worlds any choice."""
    p = person(d)
    shown = s.db.opened[1] if mistake("newer information ignored") and s.db.opened else None
    may = [(q, r) for q in range(3) if q != p for r in (may_tick(s, d, q, shown),) if r is not None]
    careful = tuple((q, tuple(map(min, r, s.truth.right[q]))) for q, r in may if s.truth.right[q] != -1)
    if rule("rights_shown") == "no":
        return sorted({tuple((q, r) for q, r in may if s.truth.right[q] != -1), tuple(may)})
    if W.ticks == "any":
        return sorted({tuple(x for j, x in enumerate(may) if some >> j & 1) for some in range(1 << len(may))} | {careful})
    return sorted({tuple(may), careful})


def not_my_admins(s, d):
    """This device sees a start that the admin its log names does not confirm."""
    return not one_click(s, d) and not admin_confirms(s)


def hands_over_again(s):
    """The server's log names somebody who gave the role away before the loss, and
    who has a device in the team: he hands it over again, no new start is needed.
    Not if the real admin has no login record on the server: then he starts himself."""
    log = s.db.log
    boss = team(log).admin
    return bool(log.prev or not log.n) and bool(s.db.acc[s.truth.admin].login) and is_member(log, s.truth.admin) and boss != s.truth.admin and any(
        person(e) == boss and not locked(s, e) and (state_of(s, e) == STEP or state_of(s, e) == START and one_click(s, e))
        for e in range(len(W.devices)))


def asks_for_start(s):
    """Somebody in the team tells the admin that a new start is needed."""
    for d in range(len(W.devices)):
        if s.truth.right[person(d)] == -1:
            continue
        st = state_of(s, d)
        if clocked() and add_end(s.db, s.devs[d].log) != s.db.ends:
            continue                                        # first it hands in its log end: perhaps with a number from the wrong hour
        if st == LOST or st in (START, OUT) and not s.db.wait and s.db.log.n > s.devs[d].log.n and not_my_admins(
                s, d) and not hands_over_again(s):
            return True
    return False


# --------------------------------------------------------- the lying server

def lies(s):
    """What a lying server can answer. It keeps every state it ever had (in
    `backups`) and can go on from any of them at any moment (event "switch").
    Besides, in one answer: a false "I know your last commit", a false "I lost
    data", a row left out, the rows of one state with the log of another. It
    cannot sign, so it cannot invent."""
    db = s.db
    out = [(None, s), (("knows",), s._replace(db=db._replace(toks=(1,) + db.toks))),
           (("waits",), s._replace(db=db._replace(wait=1)))]
    for i, r in enumerate(db.rows):
        if r:
            out.append((("hides", i), s._replace(db=db._replace(rows=put(db.rows, i, 0), toks=(1,) + db.toks))))
    for k, (other, _file) in enumerate(s.backups):
        if other.log != db.log and other.rows != db.rows:
            out.append((("mixes", k), s._replace(db=db._replace(rows=other.rows, toks=(1,) + db.toks))))
    return out


def forged_row(s, i):
    """Carol, removed or only a reader, writes a row with a key she has, and the
    lying server puts it in the place of the right one."""
    r = s.db.rows[i]
    if not r or not shared(i) or r[3] == CAROL or not dict(s.holders).get(r[1], 0) & bit(CAROL):
        return None
    if s.truth.right[CAROL] != -1 and s.truth.right[CAROL][AREA[i]] >= 2:
        return None
    c = s.fresh
    s = s._replace(fresh=c + 1, typed=s.typed + ((c, int(number(s, r[0])) + 1, 12 if s.truth.right[CAROL] == -1 else 4, 0, (r[0],), 0),))
    return commit(s, s.db._replace(rows=put(s.db.rows, i, (c, r[1], 0, CAROL, r[4]))))


def remember(s, lied_from=None):
    """Nothing the server does destroys a state it had. An answer that changed
    nothing on the server leaves it as it was; a lie itself is not kept."""
    if lied_from is not None and s.db.head == lied_from.db.head:
        s = s._replace(db=lied_from.db)
    if s.db.toks[0] == 1:
        s = s._replace(db=s.db._replace(toks=s.db.toks[1:]))
    x = s.db._replace(ends=(), opened=0)                    # tokens do not count: he can claim to know any
    if all(x[:3] != b[0][:3] or x[5:] != b[0][5:] for b in s.backups):
        s = s._replace(backups=s.backups + ((x, 0),))
    return s


# ----------------------------------------- making equal states look the same

def tidy(s):
    """Forget what no rule can ever ask for again, so that more states meet."""
    left = dict(zip(KINDS, s.left))
    if not left["loss"] and not W.lying and s.backups and not left["forge"]:
        s = s._replace(backups=())
    dbs = [s.db] + [b[0] for b in s.backups]
    asked = {D.seen for D in s.devs} | {db.head for db in dbs} | {1}

    def trim(db):
        toks = tuple(t for t in db.toks if t in asked)
        return db if toks == db.toks else db._replace(toks=toks)

    db = trim(s.db)
    if db is not s.db:
        s = s._replace(db=db)
    if s.backups:
        backups = tuple(b if x is b[0] else (x, b[1]) for b in s.backups for x in (trim(b[0]),))
        if any(a is not b for a, b in zip(backups, s.backups)):
            s = s._replace(backups=backups)
    # contents nobody has any more
    place = {}
    for db in dbs:
        for i, r in enumerate(db.rows):
            if r:
                place[r[0]] = i
    for D in s.devs:
        for i in range(len(W.items)):
            place[D.rows[i]] = place[D.shut[i]] = i
            if D.unsent[i]:
                place[D.unsent[i][0]] = i
            for c in D.old[i]:
                place[c] = i
            if D.aside and rule("save") == "before download":
                place[D.aside[i]] = i
    typed = s.typed
    if any(e[0] not in place for e in typed):
        gone = [e for e in typed if e[0] not in place]
        keep = [e for e in typed if e[0] in place]
        dropped = {g[0] for g in gone if g[2] & 2}
        while True:                                         # he dropped it: so also what it had replaced
            more = {o for g in gone if g[0] in dropped for o in g[4]} - dropped
            if not more:
                break
            dropped |= more
        if dropped:
            keep = [e[:2] + (e[2] | 2,) + e[3:] if e[0] in dropped else e for e in keep]
        for g in gone:
            keep = [e[:4] + (tuple(sorted((set(e[4]) - {g[0]}) | (set(g[4]) - {e[0]}))),) + e[5:] if g[0] in e[4] else e
                    for e in keep]
        alive = {e[0] for e in keep}
        typed = tuple(e[:4] + (tuple(o for o in e[4] if o in alive), e[5] if e[5] in alive else 0) for e in keep)
    if not W.lying and rule("numbers") == "time":           # only the order of the numbers of one item matters
        ranks = {}
        for e in typed:
            ranks.setdefault(place[e[0]], set()).add(e[1])
        ranks = {i: squeezed(vs) if clocked() else {v: n for n, v in enumerate(sorted(vs), 1)} for i, vs in ranks.items()}
        new = tuple((e[0], ranks[place[e[0]]][e[1]]) + e[2:] for e in typed)
        typed = new if new != typed else typed
        s = tidy_logins(s)
    keys = {r[1] for db in dbs for r in db.rows if r} | {k for db in dbs if db.log for k in team(db.log).keys}
    holders = s.holders if all(h[0] in keys for h in s.holders) else tuple(h for h in s.holders if h[0] in keys)
    if typed is not s.typed or holders is not s.holders:
        s = s._replace(typed=typed, holders=holders)
    if s.forgot and s.forgot not in {a.login.pw for db in dbs for a in db.acc if a.login} | {
            D.login.pw for D in s.devs if D.login} | {L.pw for f in [s.file] + [b[1] for b in s.backups] if f
                                                      for L in f[1] if L} | {x[1].pw for db in dbs for x in db.asks if x}:
        s = s._replace(forgot=0)
    return tidy_logs(s)


def tidy_logins(s):
    """Of the numbers of login records only the order matters."""
    seen = [set(), set(), set()]
    for db in (s.db, *[b[0] for b in s.backups]):
        for p in (0, 1, 2):
            L, x = db.acc[p].login, db.asks[p]
            if L:
                seen[p].add(L.number)
            if x:
                seen[p].add(x[1].number)
    for f in (s.file, *[b[1] for b in s.backups]):
        if f:
            for p in (0, 1, 2):
                if f[1][p]:
                    seen[p].add(f[1][p].number)
    for d, D in enumerate(s.devs):
        if D.login:
            seen[person(d)].add(D.login.number)
    ranks = [squeezed(x) if clocked() else {v: n for n, v in enumerate(sorted(x), 1)} for x in seen]
    if all(v == n for x in ranks for v, n in x.items()):
        return s

    def each(change):
        def acc(a):
            return tuple(x._replace(login=change(p, x.login)) if x.login else x for p, x in enumerate(a))

        def file(f):
            return (f[0], tuple(change(p, L) if L else L for p, L in enumerate(f[1])), f[2]) if f else f

        def base(db):
            return db._replace(acc=acc(db.acc), asks=tuple((x[0], change(p, x[1])) if x else x for p, x in enumerate(db.asks)))

        devs = tuple(D._replace(login=change(person(d), D.login)) if D.login else D for d, D in enumerate(s.devs))
        return s._replace(db=base(s.db), file=file(s.file), backups=tuple((base(b[0]), file(b[1])) for b in s.backups), devs=devs)

    return each(lambda p, L: L._replace(number=ranks[p][L.number]))


@lru_cache(maxsize=1 << 16)
def shortened(log, uid):
    """The log from its part `uid` on; of what was before, only what a replay keeps."""
    if log.uid != uid:
        return log._replace(prev=shortened(log.prev, uid))
    if not log.prev:
        return log
    old = team(log.prev)
    members = tuple((m[0], m[1]) if m else 0 for m in old.members)
    keys = tuple(1 if k else 0 for k in old.keys)
    recs = tuple(("was", p, (old.removed >> p & 1, tuple(x >> p & 1 for x in old.lowered), old.retired[p]), (), 0)
                 for p in range(3))
    return log._replace(prev=Log((), -1, old.admin, 1, members, keys, recs))


def tidy_logs(s):
    """If every log of the state contains a start, what came before it is told
    apart by nothing but its result."""
    if not s.db.log or not s.db.log.prev:
        return s
    logs = [s.db.log] + [D.log for D in s.devs if D.log] + list(s.db.ends) + [
        x for b in s.backups for x in (b[0].log, *((b[1][0], *b[1][2]) if b[1] else ())) + b[0].ends if x] + (
            [s.file[0], *s.file[2]] if s.file else [])
    part = s.db.log
    while part.prev and part.prev.n != -1:
        uid, n = part.uid, len(part.recs)
        if all(holds(k, uid) for k in logs):
            break
        part = part.prev
    if not part.prev or part.prev.n == -1 or not all(holds(k, part.uid) for k in logs):
        return s
    uid = part.uid

    def cut(k):
        return shortened(k, uid) if k else k

    def base(db):
        return db._replace(log=cut(db.log), ends=tuple(cut(k) for k in db.ends))

    def file(f):
        return (cut(f[0]), f[1], tuple(cut(k) for k in f[2])) if f else f

    return s._replace(db=base(s.db), file=file(s.file), backups=tuple((base(b[0]), file(b[1])) for b in s.backups),
                      devs=tuple(D._replace(log=cut(D.log)) for D in s.devs))


def holds(log, uid):
    while log:
        if log.uid == uid:
            return True
        log = log.prev
    return False


# ---------------------------------------------------- everybody does his step

class Stuck(Exception):
    pass


def finished(s):
    """Every device of every person in the team is in step, has everything it may
    read, nothing unsent and nothing to look through; the team is as decided."""
    db, truth = s.db, s.truth
    if db.wait or not db.log or team(db.log).admin != truth.admin:
        return False
    here = {person(d) for d in range(len(W.devices))}
    for p in range(3):
        m = team(db.log).members[p]
        if m and truth.right[p] == -1 or not m and truth.right[p] != -1 and p in here:
            return False
        if m and p in here and any(x != y for x, y, k in zip(truth.right[p], m[1], team(db.log).keys) if k):
            return False
    for d, D in enumerate(s.devs):
        if truth.right[person(d)] == -1:
            continue
        if state_of(s, d) != STEP or D.seen != db.head or any(D.unsent) or any(D.old) or D.aside or D.login.shares:
            return False
        if locked(s, d):
            return False
        for i, r in enumerate(db.rows):
            if not page(d) and may_read(db.log, person(d), i) and D.rows[i] != (r[0] if r else 0) and not (
                    r and (not opens_here(D, r, i) or not writer_ok(db.log, r, i))):
                return False
            if OWNER[i] == person(d) and opens_here(D, r, i) and not folder_keys(db, person(d)) >> i & 1:
                return False                                # his next new device could not open it
    return True


def named_admins(s):
    """Whom the surviving logs name as the admin (a log that is only the beginning
    of another one is ignored)."""
    if s.db.log and not s.db.wait:
        return {team(s.db.log).admin}
    logs = [D.log for D in s.devs] + list(s.db.ends) + [s.db.log] + ([s.file[0]] if s.file else [])
    return {team(k).admin for k in logs if k and not any(o and o != k and continues(o, k) for o in logs)}


def hopeless(s):
    """None of these has a device or a login record on the server."""
    named = named_admins(s)
    return not any(s.db.acc[p].login for p in named) and not any(
        D.login for d, D in enumerate(s.devs) if person(d) in named)


def same_state(s, d):
    """Every answer carries a hash over all rows this person may read."""
    if page(d):
        return True
    D = s.devs[d]
    for i, r in enumerate(s.db.rows):
        if may_read(s.db.log, person(d), i):
            if r and (not opens_here(D, r, i) or not writer_ok(s.db.log, r, i)):
                if D.shut[i] != r[0] and rule("unreadable") == "conflict":
                    return False
            elif D.shut[i] or r and D.rows[i] != r[0]:
                return False
    return True


def next_way_out(s):
    """The next step if no failure happens any more and everybody does what the
    sentence of his state says. Only messages from above; nothing is thrown away.
    A device of a person who is not in the team by the admin's decision is left out."""
    devices = [d for d in range(len(W.devices)) if s.truth.right[person(d)] != -1]
    boss = s.truth.admin
    state = {d: state_of(s, d) for d in devices}
    n_items = range(len(W.items))

    def tries():
        for d in devices:                                   # everybody hands in what he knows
            yield ("use shares", d), use_shares(s, d)
            if state[d] == PASSWORD:
                yield ("type password", d, None), type_password(s, d)
            if state[d] == LOST:
                yield ("contact", d, None), contact(s, d)
        if s.db.wait and not s.db.code or not s.db.wait and LOST in state.values():
            yield ("command",), command(s)
        if s.db.wait:
            for d in devices:
                if state[d] == NEW and person(d) in named_admins(s) | {boss}:
                    yield ("sign in", d, None), sign_in(s, d)
            can = [d for d in devices if may_start(s, d) and state[d] != PASSWORD]
            can = [d for d in can if person(d) == boss] or can      # else he hands the role over again afterwards
            can.sort(key=lambda d: (-s.devs[d].log.n, -size(s.devs[d].log)))
            for d in can[:1]:
                yield ("open start", d), open_start(s, d)
                ticked = tuple((q, tuple(map(min, r, s.truth.right[q]))) for q in range(3)
                               if q != person(d) and s.truth.right[q] != -1
                               for r in (may_tick(s, d, q),) if r is not None)
                yield ("finish start", d, ticked, True), finish_start(s, d, ticked, True)
            if not can and hopeless(s):
                raise Stuck("the only admin has no device any more and the server lost his login record")
            raise Stuck("no device can make the start")
        for d in devices:
            if state[d] == START:
                yield ("accept", d, None), accept(s, d)
                yield ("contact", d, None), contact(s, d)
            if state[d] == OUT:
                if not one_click(s, d) and not admin_confirms(s):
                    continue                                # not his team: he waits for his own admin
                yield ("contact", d, None), contact(s, d)       # a newer login record of the server comes first
                yield ("ask", d), ask(s, d)
            if state[d] == NEW:
                yield ("sign in", d, None), sign_in(s, d)
            if state[d] == STEP:
                D = s.devs[d]
                if D.seen != s.db.head or not same_state(s, d) or newer_login(D.login, s.db.acc[person(d)].login) or D.aside or D.log != s.db.log or not same_login(
                        D.login, s.db.acc[person(d)].login) or D.login.shares:
                    yield ("contact", d, None), contact(s, d)
                for i in n_items:
                    yield ("right gone", d, i), right_gone(s, d, i)
                    yield ("resolve", d, i, "mine"), resolve(s, d, i, True)
                    yield ("push", d, i, None), push(s, d, i)
                    if D.old[i]:
                        better = newer_here(s, D.old[i][0], current(s, d, i), not D.shut[i])
                        yield ("look", d, i, "tick" if better else "untick"), look(s, d, i, better)
        for d in devices:                                   # what the admin does
            if state[d] != STEP or not s.db.log or team(s.db.log).admin != person(d):
                continue
            if any(state[e] not in (NEW, OUT) for e in devices if person(e) == boss):
                yield ("hand over", d, boss), hand_over(s, d, boss)
            for q in range(3):
                if q == person(d):
                    continue
                if s.truth.right[q] == -1:
                    yield ("remove again", d, q), remove(s, d, q)
                    continue
                yield ("admit back", d, q), admit(s, d, q)
                for a in range(len(W.areas)):
                    if is_member(s.db.log, q) and s.truth.right[q][a] != right(s.db.log, q, a):
                        yield ("set right again", d, q, a), set_right(s, d, q, a, s.truth.right[q][a])
        for d in devices:                                   # a last resort of the specification
            if state[d] != STEP or not s.db.log or team(s.db.log).admin != person(d):
                continue
            for q in range(3):
                if s.truth.right[q] == -1 or q == person(d):
                    continue
                if any(person(e) == q and state[e] == NEW for e in devices):
                    yield ("invite", d, q), invite(s, d, q)
        for d in devices:
            yield ("join", d), join(s, d)
        if not s.db.wait and asks_for_start(s):             # somebody else's start: the real admin makes one
            yield ("command",), command(s)
        for d in devices:                                   # the admin's only device knows better than the start
            if state[d] == START and person(d) == boss and questions(s, d):
                yield ("command",), command(s)

    for label, new in tries():
        if new is None:
            continue
        decided = set()
        if not isinstance(new, State):
            new, decided = new
        if new != s:
            return label, new, decided
    where = sorted({(W.devices[d][0], state[d]) for d in devices if state[d] != STEP})
    raise Stuck("; ".join(f"{n}: {st}" for n, st in where) or "all in step, but not equal")
