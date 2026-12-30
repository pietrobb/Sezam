"""A team log made at random through the ordinary door, and somebody who forges one.

``Honest`` is the team: every record goes through ``append``, what the server
does with POST /api/team-log. ``Forger`` signs whatever its keys allow on top of
a log it chose. The new start after a loss needs the same three (owed.json, 7
and 8). Moved here from the test of the old restore door (package X).
"""

from __future__ import annotations

import asyncio
import atexit
import copy
import hashlib
import itertools
from dataclasses import dataclass

from hypothesis import strategies as st
from nacl.signing import SigningKey

from server.app import team_log
from server.app.errors import ApiError
from sezam import teamlog
from tests.test_server_spec import MockDatabase, _create_regular_user

NAMES = ("A", "B", "C")  # registered accounts; A founds the honest log
MADE_UP = "D"  # no account on the server
# Review e443cbc H3: accounts the main path refuses to name, which the generator
# never had: P registered but not approved yet, N approved without keys.
WAITING, KEYLESS = "P", "N"
OTHERS = (WAITING, KEYLESS)
IDS = {name: f"0{name}" + "0" * 24 for name in NAMES + (MADE_UP,) + OTHERS}
NAME_OF = {uid: name for name, uid in IDS.items()}
FOLDERS = ("0F" + "0" * 23 + "1", "0F" + "0" * 23 + "2")


@dataclass(frozen=True)
class Key:
    sk: SigningKey
    enc: str

    @property
    def pk(self) -> str:
        return bytes(self.sk.verify_key).hex()


class Keys:
    """Deterministic keys, so Hypothesis replays and shrinks an example exactly."""

    def __init__(self):
        self._n = itertools.count()

    def new(self) -> Key:
        seed = hashlib.sha256(b"inv2-%d" % next(self._n)).digest()
        return Key(SigningKey(seed), hashlib.sha256(b"enc" + seed).hexdigest())

    def recovery_pk(self) -> str:
        seed = hashlib.sha256(b"inv2-recovery-%d" % next(self._n)).digest()
        return bytes(SigningKey(seed).verify_key).hex()


# One loop for the whole module: a new loop per call opens a socket pair on
# Windows, and a deep run (thousands of examples) used up the local ports
# until creating a loop blocked in accept().
_LOOP = asyncio.Runner()
atexit.register(_LOOP.close)


def _run(coro):
    return _LOOP.run(coro)


async def _locked(db, fn):
    """The endpoints' transaction: the push lock first, then ``fn(cur)``."""
    async with db.transaction() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT next_seq FROM commit_counter WHERE id = 1 FOR UPDATE")
            await cur.fetchone()
            return await fn(cur)


def _active(db, uid: str) -> bool:
    """require_full_jwt: only an active account gets to any endpoint."""
    row = next((u for u in db._storage["users"] if u["id"] == uid), None)
    return row is not None and row["status"] == "active"


def append(db, records: list, uid: str, pending=None) -> bool:
    """POST /api/team-log (or a push with ``pending``: its own new identity)."""
    if not _active(db, uid):
        REFUSALS.append({"message": "require_full_jwt: the account is not active"})
        return False
    team_log.forget_cache()

    async def go():
        if not hasattr(team_log, "prepare_append"):  # the server before 0e96ca2 (M6)
            return await _locked(db, lambda cur: team_log.append(
                cur, records, uid, pending_identity=pending))
        async with db.acquire() as conn:
            async with conn.cursor() as cur:
                prepared = await team_log.prepare_append(cur, records, uid)
        await _locked(db, lambda cur: team_log.append(
            cur, records, uid, pending_identity=pending, prepared=prepared))

    try:
        _run(go())
    except ApiError as exc:
        REFUSALS.append(exc.detail)
        return False
    return True


REFUSALS: list = []  # why the last appends were refused, for the failure report


def put_back(db, records: list) -> None:
    """Records that existed once, stored with their effects and no checks."""
    if not records:
        return
    team_log.forget_cache()

    async def go(cur):
        state = await team_log.load_state(cur) or teamlog.TeamState()
        bodies = [team_log._parse(r) for r in records]
        _, steps = team_log._replay_batch(state, records)
        for record, body, step in zip(records, bodies, steps):
            await cur.execute(
                "INSERT INTO team_log (seq, prev, hash, body, sig, author, created_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (step["seq"], body["prev"], step["hash"], record["body"], record["sig"],
                 body["author"], 0),
            )
            await team_log._apply_to_users(cur, body, step)

    _run(_locked(db, go))
    db._storage["team_log"] = db._storage["team_log"]  # with its recorded end (_Storage)


def _set_row_keys(db, uid: str, signing_pk: str, encryption_pk: str) -> None:
    """What a push carrying the account's own new identity stores."""
    row = next(u for u in db._storage["users"] if u["id"] == uid)
    row["signing_pk"], row["encryption_pk"] = bytes.fromhex(signing_pk), bytes.fromhex(encryption_pk)


def _set_keys(db, uid: str, key: Key) -> None:
    _set_row_keys(db, uid, key.pk, key.enc)


def _db(storage: dict) -> MockDatabase:
    db = MockDatabase()
    db._storage.update(copy.deepcopy(dict(storage)))
    db._storage["team_log"] = db._storage.get("team_log", [])  # with its recorded end (_Storage)
    return db


class Honest:
    """The team's real history, built through the normal path only."""

    def __init__(self, keys: Keys, legacy: bool = False):
        """``legacy``: the log was founded under rules 1 and stored before
        today's appends (review e443cbc H3: the generator never had one)."""
        self.keys = keys
        self.db = MockDatabase()
        _run(self.db.create_schema())
        self.account: dict[str, list[Key]] = {}  # name -> its keys, current last
        for name in NAMES + OTHERS:
            _create_regular_user(self.db._storage, IDS[name], name.lower())
            self.account[name] = [keys.new()]
            _set_keys(self.db, IDS[name], self.account[name][-1])
        rows = {u["id"]: u for u in self.db._storage["users"]}
        rows[IDS["A"]]["is_admin"] = 1
        rows[IDS[WAITING]]["status"] = "pending"
        rows[IDS[KEYLESS]]["signing_pk"] = rows[IDS[KEYLESS]]["encryption_pk"] = None
        self.state = teamlog.TeamState()
        self.records: list[dict] = []
        self.snapshots: list[tuple[int, dict]] = []  # (records so far, server storage)
        genesis = [("genesis", "A", {
            "org": "0G" + "0" * 24, "user_id": IDS["A"],
            "signing_pk": self.current("A").pk, "encryption_pk": self.current("A").enc,
        })]
        if legacy:
            genesis.append(("member.add", "A", {
                "user_id": IDS["B"], "signing_pk": self.current("B").pk,
                "encryption_pk": self.current("B").enc, "role": "member",
            }))
        assert self._commit("A", genesis, rules=1 if legacy else None)

    def current(self, name: str) -> Key:
        return self.account[name][-1]

    def admin(self) -> str:
        return next(NAME_OF[uid] for uid, m in self.state.members.items() if m.active and m.role == "admin")

    def _commit(self, by: str, changes: list, rotate: Key | None = None, rules: int | None = None) -> bool:
        """``rules``: records stored under older rules before today (no append)."""
        state, batch = self.state, []
        try:
            for kind, author, data in changes:
                body = teamlog.next_body(state, kind, IDS[author], data)
                if rules is not None:
                    body["v"] = rules
                record = teamlog.sign_record(body, self.current(author).sk)
                state = teamlog.replay([record], state)
                batch.append(record)
        except teamlog.TeamLogError:
            return False
        pending = (rotate.pk, rotate.enc) if rotate else None
        if rules is not None:
            put_back(self.db, batch)
        elif not append(self.db, batch, IDS[by], pending):
            return False
        if rotate:
            _set_keys(self.db, IDS[by], rotate)
            self.account[by].append(rotate)
        self.state = state
        self.records += batch
        self.snapshots.append((len(self.records), copy.deepcopy(self.db._storage)))
        return True

    def step(self, data) -> None:
        admin = self.admin()
        members = self.state.members
        active = [n for n in NAMES if IDS[n] in members and members[IDS[n]].active]
        op = data.draw(st.sampled_from(["add", "add", "remove", "folder", "access", "rotate", "handover",
                                        "recovery"]))
        if op == "recovery":
            # The admin stores the org recovery blob, then names its key
            # (review c78fd19 R13-10: every client stores before it names).
            pk = self.keys.recovery_pk()
            self.db._storage["org_recovery_blobs"] = [{
                "id": 1, "created_by": IDS[admin], "recovery_signing_pk": bytes.fromhex(pk),
            }]
            self._commit(admin, [("org.recovery", admin, {"recovery_pk": pk})])
        elif op == "add":
            name = data.draw(st.sampled_from(NAMES + OTHERS))
            self._commit(admin, [("member.add", admin, {
                "user_id": IDS[name], "signing_pk": self.current(name).pk,
                "encryption_pk": self.current(name).enc, "role": "member",
            })])
        elif op == "remove":
            name = data.draw(st.sampled_from(NAMES))
            self._commit(admin, [("member.remove", admin, {"user_id": IDS[name]})])
        elif op == "folder":
            folder = data.draw(st.sampled_from(FOLDERS))
            gens = self.state.folders.get(folder, [])
            self._commit(admin, [("folder.key", admin, {
                "folder": folder, "gen": len(gens), "dek_id": _dek(len(self.records)),
                "prev_dek_id": gens[-1][0] if gens else None,
            })])
        elif op == "access":
            folder = data.draw(st.sampled_from(FOLDERS))
            name = data.draw(st.sampled_from(NAMES))
            level = data.draw(st.sampled_from(["read", "write", None]))
            self._commit(admin, [("access.set", admin, {"folder": folder, "user_id": IDS[name], "level": level})])
        elif op == "rotate":
            name = data.draw(st.sampled_from(active))
            new = self.keys.new()
            self._commit(name, [_rotation(self.state, name, new)], rotate=new)
        else:
            name = data.draw(st.sampled_from(active))
            self._commit(admin, [
                ("member.role", admin, {"user_id": IDS[name], "role": "admin"}),
                ("member.role", admin, {"user_id": IDS[admin], "role": "member"}),
            ])


def _dek(n: int) -> str:
    return "0K" + f"{n:024d}"


def _rotation(state, name: str, new: Key) -> tuple:
    uid = IDS[name]
    sig = new.sk.sign(teamlog.new_key_message(state.head_hash, uid, new.pk, new.enc)).signature.hex()
    return ("member.keys", name, {"user_id": uid, "signing_pk": new.pk, "encryption_pk": new.enc,
                                  "new_key_sig": sig})


class Forger:
    """A member that signs whatever its keys allow on top of a log it chose."""

    def __init__(self, honest: Honest, me: str, state, stolen: str | None = None):
        """``stolen``: an account whose current identity key the forger holds
        too (review e443cbc H3); it signs in and appends as that account."""
        self.honest, self.me, self.state = honest, me, state
        self.held: list[Key] = list(honest.account[me])  # its own account's keys
        if stolen is not None:
            self.held.append(honest.current(stolen))
        self.records: list[dict] = []
        self.labels: list[str] = []
        self.rules = state.rules or teamlog.FORMAT_VERSION

    def _key_of(self, uid: str):
        member = self.state.members.get(uid)
        return next((k for k in self.held if member is not None and k.pk == member.signing_pk), None)

    def _try(self, kind: str, author: str, data: dict, key: Key) -> None:
        body = teamlog.next_body(self.state, kind, author, data)
        body["v"] = self.rules  # a log still at rules 1 takes rules 1 records on replay
        record = teamlog.sign_record(body, key.sk)
        try:
            self.state = teamlog.replay([record], self.state)
        except teamlog.TeamLogError:
            return
        self.records.append(record)
        self.labels.append(f"{kind}({NAME_OF.get(author, '?')}->{NAME_OF.get(data.get('user_id'), '-')})")

    def _keys_for(self, data, target: str) -> tuple[str, str]:
        # A real account's public keys pass a check of the final keys; the
        # forger's own keys are the ones it can sign with later.
        choice = data.draw(st.sampled_from(["real", "real", "real", "own", "fresh"]))
        if choice == "real" and target in self.honest.account:
            key = self.honest.current(target)  # a real account's public keys
        elif choice == "own":
            key = self.held[-1]
        else:
            key = self.honest.keys.new()
            self.held.append(key)
        return key.pk, key.enc

    def genesis(self, data) -> None:
        founder = data.draw(st.sampled_from(("A",) + NAMES + (MADE_UP,)))  # A: the real admin
        own = data.draw(st.sampled_from((False, False, True)))
        key = self.held[-1] if own else self.honest.keys.new()
        self.held.append(key)
        self._try("genesis", IDS[founder], {
            "org": "0H" + "0" * 24, "user_id": IDS[founder], "signing_pk": key.pk, "encryption_pk": key.enc,
        }, key)

    def step(self, data) -> None:
        """One record the rules take: the draws only pick among such moves, so
        short examples reach deep forgeries."""
        members = self.state.members
        mine = sorted(uid for uid, m in members.items() if m.active and self._key_of(uid))
        if not mine:
            return
        admins = [uid for uid in mine if members[uid].role == "admin"]
        kinds = ["member.keys"]
        if admins:
            kinds = ["member.add"] * 3 + ["member.remove"] * 3 + ["member.role"] * 2 + kinds + [
                "folder.key", "access.set", "org.recovery"]
        if self.state.rules == 1 and data.draw(st.booleans()):
            self.rules = data.draw(st.sampled_from(teamlog.RULES_VERSIONS))
        kind = data.draw(st.sampled_from(kinds))
        author = data.draw(st.sampled_from(mine if kind == "member.keys" else admins))
        key = self._key_of(author)
        everyone = NAMES + (MADE_UP,) + OTHERS
        if kind == "org.recovery":
            self._try(kind, author, {"recovery_pk": self.honest.keys.recovery_pk()}, key)
            return
        active = [n for n in everyone if IDS[n] in members and members[IDS[n]].active]
        if kind == "member.add":
            outside = [n for n in everyone if n not in active]
            if not outside:
                return
            target = data.draw(st.sampled_from(outside))
            pk, enc = self._keys_for(data, target)
            role = data.draw(st.sampled_from(("admin", "admin", "member")))
            self._try(kind, author, {"user_id": IDS[target], "signing_pk": pk, "encryption_pk": enc, "role": role}, key)
        elif kind == "member.remove":
            target = data.draw(st.sampled_from(active))
            self._try(kind, author, {"user_id": IDS[target]}, key)
        elif kind == "member.role":
            target = data.draw(st.sampled_from(active))
            role = "member" if members[IDS[target]].role == "admin" else "admin"
            self._try(kind, author, {"user_id": IDS[target], "role": role}, key)
        elif kind == "member.keys":
            new = self.honest.keys.new()
            self.held.append(new)
            _, name, payload = _rotation(self.state, NAME_OF[author], new)
            self._try(kind, author, payload, key)
        elif kind == "folder.key":
            folder = data.draw(st.sampled_from(FOLDERS))
            gens = self.state.folders.get(folder, [])
            self._try(kind, author, {
                "folder": folder, "gen": len(gens), "dek_id": _dek(10_000 + self.state.head_seq),
                "prev_dek_id": gens[-1][0] if gens else None,
            }, key)
        else:
            folder = data.draw(st.sampled_from(FOLDERS))
            target = data.draw(st.sampled_from(everyone))
            level = data.draw(st.sampled_from(["read", "write", None]))
            self._try(kind, author, {"folder": folder, "user_id": IDS[target], "level": level}, key)
