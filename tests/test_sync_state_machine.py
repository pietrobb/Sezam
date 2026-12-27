"""Stateful sync test: random combinations of operations on several devices.

Five review rounds kept finding bugs that only show up when two mechanisms
meet (a pending re-key and a delete, a rollback and a full resync, ...). A
test per reported scenario cannot keep up with the number of combinations,
so this one lets Hypothesis combine the operations itself and checks, after
every settle, the properties that must hold whatever happened before:

* every device ends up with the same vault, and so does a brand-new device
  connected to the account;
* every change any device made is either in the final state's history or
  was dropped by an explicit conflict decision — nothing disappears without
  a trace;
* sync settles: no unsent objects, open conflicts, pending key changes,
  pending re-keys or queued revocations are left behind, and no step raises
  an error the user has no way out of;
* every device unlocks with the account's current password;
* a team member: once revoked, holds the key of nothing live; while active,
  opens every envelope of theirs and keeps every folder shared with them.

The devices are the unmodified desktop code (Vault, SyncClient, the CLI
connect flow) against the real FastAPI app under uvicorn on loopback with
the in-memory database from test_server_spec.

Default run is derandomized and short so the suite stays fast and
deterministic. For a deep random run:

    set SEZAM_STATEFUL_EXAMPLES=300
    python -m pytest -q tests/test_sync_state_machine.py
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import hashlib
import itertools
import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

import pytest
import uvicorn
from hypothesis import HealthCheck, settings
from hypothesis import event as coverage_event
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    invariant,
    precondition,
    rule,
    run_state_machine_as_test,
)
from nacl.exceptions import CryptoError
from nacl.signing import SigningKey

from sezam.vault import pending_states as pending_store
from sezam import cli, teamlog
from sezam.mcp import control
from sezam.vault import ai_access, oplock
from sezam.crypto.aead import BlobKind, parse_envelope
from sezam.crypto.envelope_crypto import open_envelope
from sezam.crypto.keys import generate_keypair
from sezam.models import EntryMeta, NodeMeta, bytes_to_ulid, new_ulid
from sezam.vault import org_recovery_server, outbox, revocation, trash
from sezam.crypto.shamir import reconstruct_secret
from sezam.vault.crud import Vault
from sezam.vault.db import VaultChangedElsewhere
from sezam.vault.dek import DEKManager, TeamKeyRefused
from sezam.vault.key_rotation import org_recovery_signing_key
from sezam.vault.pending_states import pending_states, rekey_batch
from sezam.vault.rekey_abandon import abandon_pending_rekey
from sezam.vault.sealed import open_sealed
from sezam.vault.sync_client import KeyEpochStale, SyncClient, TofuKeyChangeError
from sezam.vault.sync_common import SERVER_ROLLBACK_META, STALE_OWN_WRAPS_META, ServerError
from tests.test_integration_client_server import PARAMS, PASSWORD
from tests.test_server_spec import MockDatabase, delete_only_the_log
from tests import property_seeds
from tests import server_field_lies as field_lies
from tests.server_admin_lie import users_row_deciding
from tests.node_support import fetchable_socket, node_problem
from tests.phone_device import PhoneDevice, flutter
from tests.web_tab import WebTab

NODE = node_problem() is None  # the web tab needs Node >= 24.7
WEB = "W"
# The phone: one `flutter test` per example that opens it, so only where asked
# (the nightly job's phone run, the scripted tests below).
PHONE = flutter() is not None and os.environ.get("SEZAM_SM_PHONE") == "1"
PHONE_DEVICE = "P"
DEEP = int(os.environ.get("SEZAM_STATEFUL_EXAMPLES", "0"))
MAX_DEVICES = 3
MAX_MEMBERS = 2
SETTLE_ROUNDS = 6


class _Server:
    """One uvicorn for the whole test; a fresh in-memory database per example."""

    def __init__(self, tmp: Path, wrap=None):
        """``wrap``: an ASGI wrapper around the server's app (the server
        faults of tests/test_sync_conformance.py)."""
        from server.app.config import JWTKeyManager, ServerConfig
        from server.app.main import app

        key_file = tmp / "jwt.key"
        key_file.write_bytes(bytes(SigningKey.generate()))
        self._jwt = JWTKeyManager(str(key_file))
        self._config = ServerConfig(
            jwt_expiry_seconds=3600,
            jwt_onboarding_expiry_seconds=900,
            hmac_server_secret="state-machine-server-secret",
            recovery_ip_max_failures_per_hour=10_000,
            recovery_max_total=10_000,
        )
        self._sock = fetchable_socket()  # the web client reaches it with Node's fetch
        self.url = f"http://127.0.0.1:{self._sock.getsockname()[1]}"
        # The lying server of the web (server_lies_to_the_web_in_a_field).
        self.liar = field_lies.ReplyLiar(wrap(app) if wrap else app)
        self._uv = uvicorn.Server(uvicorn.Config(self.liar, lifespan="off", ws="none", log_level="warning"))
        self._thread = threading.Thread(target=self._uv.run, kwargs={"sockets": [self._sock]}, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 10
        while not self._uv.started:
            assert time.monotonic() < deadline, "uvicorn did not start"
            time.sleep(0.02)

    def reset(self) -> MockDatabase:
        from server.app.dependencies import set_globals

        db = MockDatabase()
        asyncio.run(db.create_schema())
        set_globals(self._config, db, self._jwt)
        return db

    def close(self) -> None:
        self._uv.should_exit = True
        self._thread.join(timeout=10)
        self._sock.close()


# ── Reading a device's state ──
#
# A state is (alive, name, parent) for every folder and entry, deleted ones
# included. Every write uses a fresh name, so a name identifies the write.


def _open(vault, blob, object_id: str, version: int, kind: BlobKind, deleted: bool) -> bytes:
    blob = bytes(blob)
    dek = vault.dek_mgr.unlock_dek(bytes_to_ulid(parse_envelope(blob).dek_id))
    return open_sealed(blob, dek, object_id, version, kind, deleted=deleted)[0]


def _foreign_trees(vault, root: str | None) -> set[str]:
    """Another account's tree: the server sends every object, and a top-level
    node other than this account's root that this vault cannot open is
    someone else's (a second admin's). What of it this vault cannot open
    stays out; an unreadable item of our own is still a finding."""
    tops = set()
    for row in vault.db.fetchall(
        "SELECT id, encrypted_meta, version, is_deleted FROM nodes WHERE parent_id IS NULL AND id != ?",
        (root or "",),
    ):
        try:
            _open(vault, row["encrypted_meta"], row["id"], row["version"], BlobKind.NODE_META,
                  bool(row["is_deleted"]))
        except Exception:  # noqa: BLE001
            tops.add(row["id"])
    if not tops:
        return set()
    marks = ",".join("?" * len(tops))
    return {r["id"] for r in vault.db.fetchall(
        f"WITH RECURSIVE t(id) AS (SELECT id FROM nodes WHERE id IN ({marks}) UNION "
        "SELECT n.id FROM nodes n JOIN t ON n.parent_id = t.id) SELECT id FROM t "
        "UNION SELECT e.id FROM entries e JOIN t ON e.node_id = t.id", tuple(tops))}


def snapshot(vault) -> dict[str, tuple]:
    root = vault.db.get_meta("root_node_id")
    foreign = _foreign_trees(vault, root)
    out: dict[str, tuple] = {}
    for row in vault.db.fetchall(
        "SELECT id, parent_id, encrypted_meta, version, is_deleted FROM nodes"
    ):
        if row["id"] == root:
            continue
        try:
            name = NodeMeta.from_json(
                _open(vault, row["encrypted_meta"], row["id"], row["version"],
                      BlobKind.NODE_META, bool(row["is_deleted"]))
            ).name
        except Exception as exc:  # noqa: BLE001 — reported as a finding below
            if row["id"] in foreign:
                continue
            name = f"<unreadable: {type(exc).__name__}: {exc}>"
        parent = "ROOT" if row["parent_id"] == root else row["parent_id"]
        out[row["id"]] = (not row["is_deleted"], name, parent)
    for row in vault.db.fetchall(
        "SELECT id, node_id, encrypted_meta, version, is_deleted FROM entries"
    ):
        try:
            name = EntryMeta.from_json(
                _open(vault, row["encrypted_meta"], row["id"], row["version"],
                      BlobKind.ENTRY_META, bool(row["is_deleted"]))
            ).name
        except Exception as exc:  # noqa: BLE001
            if row["id"] in foreign:
                continue
            name = f"<unreadable: {type(exc).__name__}: {exc}>"
        parent = "ROOT" if row["node_id"] == root else row["node_id"]
        out[row["id"]] = (not row["is_deleted"], name, parent)
    return out


def _live(snap: dict[str, tuple]) -> dict[str, tuple]:
    return {obj: state for obj, state in snap.items() if state[0]}


def _as_bytes(value) -> bytes | None:
    if value is None:
        return None
    return bytes.fromhex(value) if isinstance(value, str) else bytes(value)


def _dirty_ids(vault) -> set[str]:
    rows = vault.db.fetchall(
        "SELECT id FROM nodes WHERE id IN (SELECT object_id FROM outbox WHERE kind = 'write') UNION SELECT id FROM entries WHERE id IN (SELECT object_id FROM outbox WHERE kind = 'write')"
    )
    return {row["id"] for row in rows}


@dataclass
class Event:
    id: int
    obj: str
    state: tuple
    device: str
    known: frozenset  # every event this write was made with knowledge of
    kind: str  # "write", "auto" (changed by sync itself), "genesis"


@dataclass
class Device:
    name: str
    vault: object
    client: object
    password: str  # what this device's vault unlocks with
    # Like the CLI: every command builds its own SyncClient, so nothing a
    # previous command kept in memory (pull etag, push cache, GC floor, the
    # audit verification point) carries over. A keeps one, like the GUI.
    per_command: bool = False


@dataclass
class Member:
    """A second user of the server: their keys (what they can open is checked
    from the server) and their own desktop vault, which syncs what is shared."""
    name: str
    user_id: str
    encryption_sk: bytes
    vault: object = None


class Injected(RuntimeError):
    pass


# revocation._push_grant: the envelope stays queued locally after a failed push.
_GRANT_DEFERRED = "it goes with the next push"


@contextlib.contextmanager
def _withholding_rekey_archives():
    """The server leaves re-key archives out of every pull while active. The
    override lives on SyncClient only for the duration; afterwards the method
    is again the one PullMixin defines (a leftover copy on SyncClient would
    shadow later fixes and break test_every_method_is_defined_once)."""
    order = SyncClient._order_pulled_objects
    SyncClient._order_pulled_objects = staticmethod(
        lambda objects: [o for o in order(objects) if o.get("object_type") != "dek_archive"])
    try:
        yield
    finally:
        del SyncClient._order_pulled_objects


def _fail_once(client, method: str, path_prefix: str, mode: str):
    """Make the next matching request fail before it is sent or after the
    server processed it (the reply is lost)."""
    real = client._request
    fired = {"done": False}

    def request(m, path, *args, **kwargs):
        if not fired["done"] and m == method and path.startswith(path_prefix):
            fired["done"] = True
            if mode == "before":
                raise Injected("network down (injected)")
            fired["reply"] = real(m, path, *args, **kwargs)
            raise Injected("reply lost (injected)")
        return real(m, path, *args, **kwargs)

    client._request = request
    undo = lambda: setattr(client, "_request", real)  # noqa: E731
    undo.fired = fired
    return undo


def _tamper_once(client, method: str, path_prefix: str, mutate, every: bool = False):
    """A malicious server: the next matching reply (or ``every`` one) is
    changed by ``mutate``."""
    real = client._request
    fired = {"done": False}

    def request(m, path, *args, **kwargs):
        reply = real(m, path, *args, **kwargs)
        if (every or not fired["done"]) and m == method and path.startswith(path_prefix) \
                and reply is not None:
            fired["done"] = True
            reply = mutate(copy.deepcopy(reply))
        return reply

    client._request = request
    undo = lambda: setattr(client, "_request", real)  # noqa: E731
    undo.fired = fired
    return undo


# What a lying server may make a client do: refuse. A crash type means the
# client was not ready for the lie.
LIES = ["replay", "replay_envelope", "epoch_up", "epoch_down", "scope", "dek_order", "weak_kdf", "access_up",
        "gc_floor"]
REFUSALS = (RuntimeError, ValueError, KeyEpochStale)


def _injected(exc: BaseException) -> bool:
    while exc is not None:
        if isinstance(exc, Injected):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


# R1 (plan WP2 3.8): every key DEKManager.unlock_dek returned, per vault file,
# since the last check of no_device_loses_key_material (the test hook). A key
# returned inside a transaction counts once that transaction commits; one
# rolled back (a pull refused as a rollback undoes the rows that opened it:
# the device never held them) does not. VaultDB.execute is wrapped too: each
# BEGIN / SAVEPOINT opens a frame of the keys opened in it, RELEASE hands its
# keys to the frame around it (or, outermost, counts them), COMMIT counts
# them all, ROLLBACK [TO] drops them. A transaction that ended unseen (a
# direct conn.commit()) counts as committed: the stricter reading.
_OPENED_KEYS: dict[str, set[str]] = defaultdict(set)
_REAL_UNLOCK_DEK = None
_REAL_EXECUTE = None


def _txn_frames(db) -> list[tuple[str, set[str]]]:
    frames = db.__dict__.setdefault("_sm_opened_frames", [])
    conn = db.__dict__.get("_conn")
    if frames and (conn is None or not conn.in_transaction):
        _OPENED_KEYS[str(db.path)].update(*(keys for _name, keys in frames))
        frames.clear()
    return frames


def _track_transaction(db, sql: str, failed: bool) -> None:
    frames = db.__dict__.setdefault("_sm_opened_frames", [])
    words = sql.split(None, 5)
    verb = words[0].upper() if words else ""
    conn = db.__dict__.get("_conn")
    if failed:
        if frames and (conn is None or not conn.in_transaction):
            frames.clear()  # SQLite rolled the transaction back with the error
        return
    path = str(db.path)
    if verb == "BEGIN":
        frames.append(("", set()))
    elif verb == "SAVEPOINT":
        frames.append((words[-1].lower(), set()))
    elif verb in ("COMMIT", "END"):
        _OPENED_KEYS[path].update(*(keys for _name, keys in frames))
        frames.clear()
    elif verb == "ROLLBACK":
        if "TO" in (w.upper() for w in words):
            name = words[-1].lower()
            at = max(i for i, (n, _k) in enumerate(frames) if n == name)
            del frames[at + 1:]
            frames[at][1].clear()
        else:
            frames.clear()
    elif verb == "RELEASE":
        name = words[-1].lower()
        at = max(i for i, (n, _k) in enumerate(frames) if n == name)
        merged = set().union(*(keys for _n, keys in frames[at:]))
        del frames[at:]
        (frames[-1][1] if frames else _OPENED_KEYS[path]).update(merged)
    _txn_frames(db)


def _record_opened_keys(on: bool) -> None:
    from sezam.vault.db import VaultDB
    from sezam.vault.dek import DEKManager

    global _REAL_UNLOCK_DEK, _REAL_EXECUTE
    if on and _REAL_UNLOCK_DEK is None:
        _REAL_UNLOCK_DEK = real = DEKManager.unlock_dek
        _REAL_EXECUTE = real_execute = VaultDB.execute

        def unlock_dek(self, dek_id):
            raw = real(self, dek_id)
            frames = _txn_frames(self._db)
            (frames[-1][1] if frames else _OPENED_KEYS[str(self._db.path)]).add(dek_id)
            return raw

        def execute(self, sql, params=()):
            _txn_frames(self)
            try:
                cursor = real_execute(self, sql, params)
            except BaseException:
                _track_transaction(self, sql, failed=True)
                raise
            _track_transaction(self, sql, failed=False)
            return cursor

        DEKManager.unlock_dek = unlock_dek
        VaultDB.execute = execute
    elif not on and _REAL_UNLOCK_DEK is not None:
        DEKManager.unlock_dek, _REAL_UNLOCK_DEK = _REAL_UNLOCK_DEK, None
        VaultDB.execute, _REAL_EXECUTE = _REAL_EXECUTE, None
        _OPENED_KEYS.clear()


def _kept_keys(path: str) -> dict[int, tuple]:
    """slot -> (id, kek_id, binding, key_mac, state) of a vault's key_store, read
    from the file (a locked vault too)."""
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return {
            row[0]: (row[1], row[2], (row[3], row[4], row[5]), row[6], row[7])
            for row in conn.execute(
                "SELECT slot, id, kek_id, team_genesis, team_folder, team_author, key_mac, state FROM key_store")
        }
    finally:
        conn.close()


class SyncMachine(RuleBasedStateMachine):
    server: _Server  # set by the test
    # Pending states that warn but hold nothing back: a settle does not wait on
    # them. The log is founded at the first invitation (ROOT_CAUSE_PLAN S6.1);
    # its way out ('sezam org-recovery-setup') is the setup_org_recovery step.
    # R12-N1: what a list from 0 left out stays named; the machine deletes
    # what was deleted elsewhere (_delete_what_was_deleted_elsewhere), the
    # rest the server still holds.
    ADVISORY: frozenset[str] = frozenset({"lone_admin_without_recovery", "not_in_servers_full_list"})

    def _waiting_members(self) -> set[str]:
        return set()

    def __init__(self):
        super().__init__()
        _record_opened_keys(True)
        self.tmp = Path(tempfile.mkdtemp(prefix="sezam_sm_"))
        self.db = self.server.reset()
        self.url = self.server.url
        self.tokens = itertools.count(1)
        self.devices: dict[str, Device] = {}
        # The field the server lies in right now (server_lies_in_a_field).
        self.field_lie: str | None = None
        self.events: dict[int, Event] = {}
        self.producers: dict[tuple, set[int]] = defaultdict(set)
        self.names: dict[str, set[str]] = defaultdict(set)
        self.knowledge: dict[str, set[int]] = {}
        self.server_known: dict[str, set[int]] = {}
        # Writes no send of their device took yet (_closure(sent_only=True)).
        self.unsent: set[int] = set()
        self.traced: set[int] = set()
        # Objects tombstone GC removed from the server -> the events their
        # tombstone was written with knowledge of.
        self.collected: dict[str, set[int]] = {}
        # A server backup: (storage, server_known) at that moment.
        self.backup: tuple | None = None
        # Accounts a restore took from the server: made after the backup.
        self.accounts_lost_by_restore: set[str] = set()
        # Members the admin removed, told that the removal waits (revoke).
        self.removals_ordered: set[str] = set()
        # Devices whose pull said only a full resync gets them going again.
        self.resync_due: set[str] = set()
        # Devices that took over a rotated identity and have not pulled since
        # (the envelopes sealed again to the new identity are on the server).
        self.takeover_unpulled: set[str] = set()
        # Account salt -> the password it was made for (a password change
        # draws a new salt), so the server's current salt names the password
        # the user knows the account by now.
        self.salt_password: dict[str, str] = {}
        self.members: dict[str, Member] = {}
        # Accounts the malicious server activated itself -> the DEK they forged an envelope on.
        self.made_up: dict[str, str] = {}
        # Folders such an account wrote below the admin's root or an unknown parent.
        self.forged_by_made_up: set[str] = set()
        # member -> every DEK id the server ever held an envelope of theirs for.
        self.member_deks: dict[str, set[str]] = defaultdict(set)
        # member -> folders a grant to them succeeded for.
        self.granted: dict[str, set[str]] = defaultdict(set)
        self.write_granted: dict[str, set[str]] = defaultdict(set)
        self.revoked: set[str] = set()
        # Members the operator made admins.
        self.admins: set[str] = set()
        # Every encryption key the account ever had (envelopes are sealed by it).
        self.admin_pks: set[bytes] = set()
        # Org recovery (Shamir) set up on one device: (device, shares, the
        # signing key the server checks the recovery's reset proof against).
        self.org: tuple[str, list, str | None] | None = None
        # Signing keys an identity rotation retired: (user id, key) - what a
        # server holding one can sign (goal #443).
        self.leaked_signers: list[tuple[str, SigningKey]] = []
        # The web client: one open tab (or None), the browser profile it
        # leaves for the next tab, what the page shows, and whether its
        # session ended (a new tab must sign in again).
        self.web: WebTab | None = None
        self.web_idb: dict | None = None
        self.web_view: dict = {}
        self.web_ended = False
        self.web_password: str | None = None  # what the tab last signed in with
        # W's writes a restore the user accepted found in the page's
        # set-aside record, not in its queue (_web_accepted_restore): event
        # -> the password that opened the record. Each must reach the server
        # or the queue again, or still be in that record
        # (_check_web_set_aside_held).
        self.web_set_aside_held: dict[int, str] = {}
        # The files the page downloaded when the user took the state of a
        # server that lied it went back, each with the password of then; None:
        # no such answer is open (_web_imports_what_the_lie_took).
        self.web_lie_files: list[tuple[str, str]] | None = None
        # The phone: its app (or None), what it shows, whether it ever signed
        # in (a vault on the phone), and what it last wrote per object.
        self.phone: PhoneDevice | None = None
        self.phone_view: dict = {}
        self.phone_signed_in_once = False
        self.phone_waits = False  # its first sign-in: _phone_sign_in_waits
        self.phone_password: str | None = None  # the one its vault opens with
        self.phone_wrote: dict[str, tuple] = {}
        self.log: list[str] = []
        # Every object a pull ever received: id -> version -> wire object,
        # what a malicious server can replay (validly signed, just old).
        self.wire: dict[str, dict[int, dict]] = defaultdict(dict)
        # device -> its DEKs a restore took back to an older wrap (R13 i14).
        self.wraps_restore_took: dict[str, set[str]] = {}
        # device -> a second process unlocked on its vault (GUI / mcp-serve).
        self.second: dict[str, Vault] = {}
        # Devices whose AI switch was pulled and not turned on since (ai_off).
        self.ai_braked: set[str] = set()
        for name in ("A", "B"):
            self._add_device(name)
        # A small shared tree, so that most steps touch objects both devices
        # hold (that is where the combinations are).
        top = self._token("F")
        self._local("A", f"create folder {top}", lambda v: v.create_node(top))
        top_id = self._folders("A")[0]
        sub = self._token("F")
        self._local("A", f"create folder {sub} under {top_id}", lambda v: v.create_node(sub, top_id))
        sub_id = next(f for f in self._folders("A") if f != top_id)
        for folder in (top_id, top_id, sub_id):
            name = self._token("E")
            self._local("A", f"create entry {name} in {folder}", lambda v, f=folder, n=name: v.create_entry(
                f, n, [{"key": "password", "value": n, "sensitive": True}]
            ))
        self._settle(lambda _obj: "server")
        self._invite_member("A")

    def teardown(self):
        # Hypothesis calls this in a finally after a failing step: the step's
        # failure is the case's (plan WP0, tldk3), the settle's is attached.
        property_seeds.keep_step_failure(self._wind_down)

    def _wind_down(self):
        try:
            if self.devices:
                self._settle(lambda _obj: "server")
                self._check_new_device_matches()
                self._withhold_archives_from_a_new_device()
        finally:
            _record_opened_keys(False)
            if self.web is not None:
                self.web.kill()
            if self.phone is not None:
                self.phone.close()
            for vault in [d.vault for d in self.devices.values()] + list(self.second.values()) + [
                m.vault for m in self.members.values() if m.vault is not None
            ]:
                with contextlib.suppress(Exception):
                    vault.lock()
            shutil.rmtree(self.tmp, ignore_errors=True)

    # ── model bookkeeping ──

    def _token(self, prefix: str) -> str:
        return f"{prefix}{next(self.tokens)}"

    def _closure(self, obj: str, state: tuple | None, sent_only: bool = False) -> set[int]:
        """What a copy of ``obj`` in ``state`` was written knowing.

        ``sent_only``: the server's copy. Stateful test SM23a: A moved an
        entry away and on into the folder C had just moved it to, kept the
        server copy of the conflict, and C edited it on. A's unsent move had
        C's state, so the server copy counted A's first move as kept and C's
        edit looked like it lost that move without a conflict. A write no send
        took is not what the server's copy was made from (unless only such
        writes made that state: then it got there in a way not modelled).
        """
        known: set[int] = set()
        states = [state]
        if state and state[0]:
            # The sync code brings a folder back from its tombstone (unsent
            # work below it): the live copy is what the deleting device wrote.
            states.append((False, *state[1:]))
        for each in states:
            producers = self.producers.get((obj, each), set())
            if sent_only and producers - self.unsent:
                producers = producers - self.unsent
            for event_id in producers:
                known |= self.events[event_id].known
        return known

    def _sent(self, device: str, obj: str) -> None:
        """A send of ``device`` took its copy of ``obj``: its writes are out."""
        self.unsent -= {e for e in self.unsent if self.events[e].device == device and self.events[e].obj == obj}

    def _kept_server_copy(self, obj: str, state: tuple | None) -> set[int]:
        """What keeping the server copy of a conflict kept.

        Nightly second-admin run on c78fd19: a move away and back here
        equalled the server copy by state, not by history, and counted as
        kept; it was dropped with the conflict. The server copy carries what
        the server knew, not this device's writes it never got.
        """
        kept = self._closure(obj, state)
        if obj in self.server_known:
            kept &= self.server_known[obj]
        return kept

    def _event(self, device: str, obj: str, state: tuple, kind: str, extra=()) -> None:
        event_id = len(self.events) + 1
        known = frozenset(self.knowledge[device] | set(extra) | {event_id})
        self.events[event_id] = Event(event_id, obj, state, device, known, kind)
        self.producers[(obj, state)].add(event_id)
        self.names[obj].add(state[1])
        self.knowledge[device].add(event_id)
        if kind == "write":
            self.unsent.add(event_id)

    def _record_local_change(self, device: str, before: dict, after: dict) -> None:
        for obj, state in after.items():
            if before.get(obj) != state:
                self._event(device, obj, state, "write")

    def _observe(self, device: str) -> dict:
        """After a sync step: learn what the device now holds."""
        return self._learn(device, snapshot(self.devices[device].vault))

    @staticmethod
    def _left_identity_behind_rollback(dev) -> bool:
        """The device's pull stopped at a server rollback, and its own log
        still names the identity this device has left (a takeover)."""
        from sezam.vault.team_log_local import local_team_state

        db = dev.vault.db
        if db.get_meta(SERVER_ROLLBACK_META) is None:
            return False
        state = local_team_state(db)
        member = state.members.get(db.get_meta("user_id")) if state is not None else None
        return member is not None and \
            member.encryption_pk != bytes(dev.vault.keypair.encryption_pk).hex()

    def _log_withholds_key(self, dev, obj: str) -> bool:
        """The account of ``dev`` is no admin in the server's log, which does
        not let it hold the key ``obj`` is sealed with."""
        state = teamlog.replay(self._server_log())
        account = dev.vault.db.get_meta("user_id")
        if state is None or teamlog.is_admin(state, account):
            return False
        row = dev.vault.db.fetchone(
            "SELECT encrypted_meta FROM nodes WHERE id = ? UNION ALL "
            "SELECT encrypted_meta FROM entries WHERE id = ?", (obj, obj))
        if row is None:
            return False
        dek_id = bytes_to_ulid(parse_envelope(bytes(row["encrypted_meta"])).dek_id)
        return dek_id in state.dek_index and not teamlog.may_hold_key(state, account, dek_id)

    def _behind_a_key_change(self, dev) -> bool:
        """The server holds a later key epoch of the device's account."""
        user_id = dev.vault.db.get_meta("user_id")
        server = [int(r.get("key_epoch") or 0) for r in self.db._storage["sync_state"] if r.get("user_id") == user_id]
        return bool(server) and server[0] > int(dev.vault.db.get_meta("key_epoch") or "0")

    def _learn(self, device: str, snap: dict) -> dict:
        known = self.knowledge[device]
        dev = self.devices.get(device)
        for obj, state in snap.items():
            if state[1].startswith("<unreadable") and dev is not None and \
                    dev.vault.db.get_meta_json(STALE_OWN_WRAPS_META):
                # Holds a key of its own in an older copy (a lying full
                # resync): it says so and pulls stop until a full resync.
                self.resync_due.add(device)
                continue
            if state[1].startswith("<unreadable") and dev is not None and self._left_identity_behind_rollback(dev):
                # Manual stateful-deep 46855934415 (R19, SecondAdminMachine@49):
                # the device took over a rotated identity; a folder key another
                # admin made reaches it only by an envelope sealed to the identity
                # it left. The one sealed again is on a server that went back
                # (reseed), whose pull stops for the full resync it says it needs.
                coverage_event("takeover of a rotated identity behind a server rollback reads after the full resync")
                self.resync_due.add(device)
                continue
            if state[1].startswith("<unreadable") and device in self.takeover_unpulled:
                # Manual stateful-deep 46992891479 (SecondAdminMachine@65, @67):
                # the same when the takeover's pull brought the log that names
                # the new identity and then stopped before the envelopes sealed
                # again to it: at a server whose tombstone GC compacted past the
                # device's checkpoint (410; the full resync it asks for brings
                # them), or at a server lying in a field (refused; the next pull
                # brings them).
                coverage_event("takeover of a rotated identity reads after its first full pull")
                continue
            if state[1].startswith("<unreadable: TeamKeyRefused") and dev is not None \
                    and self._log_withholds_key(dev, obj):
                # R16-N24 (TeamLogMachine@42/@43, gate 35): the account handed
                # the admin role over; the log gives it no access to a folder
                # whose current key another admin made (review 8bc70f7 M1: the
                # role is the authority). Back as admin, it reads it again.
                coverage_event("former admin's device refuses a key the log withholds")
                continue
            if state[1].startswith("<unreadable: TeamKeyRefused") and dev is not None \
                    and dev.vault.db.fetchone("SELECT 1 FROM team_log LIMIT 1") is None:
                # A new device that has not pulled a log yet (the server lost
                # it; an admin device puts it back on its next sync, INV-7)
                # cannot tell that the key's envelope came from an admin. The
                # settle's views must still agree, so it reads it once it has
                # the log.
                coverage_event("device without a log refuses another admin's key while the server lost it")
                continue
            if state[1].startswith("<unreadable") and dev is not None and self._behind_a_key_change(dev):
                # Review 13 (06c2adf, replay 0): C connected before A changed
                # the password; the folder keys wrapped again under the new KEK
                # open once C takes the change over (its sync refuses until
                # then, KeyEpochStale; the settle takes it over and pulls).
                coverage_event("device behind the account's key change reads after taking it over")
                continue
            assert not state[1].startswith("<unreadable"), (
                f"{device}: {obj} cannot be decrypted ({state[1]})\n" + self._trace()
            )
            if (obj, state) in self.producers:
                known |= self._closure(obj, state)
                continue
            # The sync code itself changed the object (e.g. brought a folder
            # back for an entry saved in it offline). Its content must still
            # be something a device wrote.
            assert state[1] in self.names[obj], (
                f"{device}: {obj} holds {state!r}, which no device ever wrote\n" + self._trace()
            )
            self._event(device, obj, state, "auto", self.server_known.get(obj, ()))
        return snap

    def _trace(self) -> str:
        return "steps:\n  " + "\n  ".join(self.log[-int(os.environ.get("SEZAM_SM_TRACE", "60")):])

    def _account_password(self) -> str:
        users = [u for u in self.db._storage.get("users", []) if u.get("username") == "admin"]
        if not users or not users[0].get("argon2_salt"):
            return PASSWORD
        return self.salt_password.get(bytes(users[0]["argon2_salt"]).hex(), PASSWORD)

    def _new_vault(self, path: Path) -> Vault:
        password = self._account_password()
        vault = Vault.create(path, password, PARAMS)
        vault.db.set_meta("username", "admin")
        cli._server_connect_flow(self.url, vault, password)
        assert vault.db.get_meta("server_url") == self.url, f"{path.name} did not connect"
        return vault

    def _new_client(self, vault) -> SyncClient:
        client = SyncClient(vault.db, self.url, vault.keypair, vault.db.get_meta("user_id"))
        client.set_dek_manager(vault.dek_mgr)
        real = client._request

        def recording(m, path, *args, **kwargs):
            reply = real(m, path, *args, **kwargs)
            if m == "GET" and path.startswith("/api/sync") and isinstance(reply, dict):
                for obj in reply.get("objects") or []:
                    if isinstance(obj.get("version"), int):
                        self.wire[obj["id"]].setdefault(obj["version"], copy.deepcopy(obj))
            return reply

        client._request = recording
        return client

    def _add_device(self, name: str) -> None:
        self.knowledge[name] = set()
        password = self._account_password()
        vault = Vault.create(self.tmp / name, password, PARAMS)
        vault.db.set_meta("username", "admin")
        for obj, state in snapshot(vault).items():
            self._event(name, obj, state, "genesis")
        cli._server_connect_flow(self.url, vault, password)
        assert vault.db.get_meta("server_url") == self.url, f"{name} did not connect"
        self.devices[name] = Device(name, vault, self._new_client(vault), password, per_command=name != "A")
        self.log.append(f"{name}: connect")
        self._observe(name)

    def _pick(self, data, items, label):
        items = sorted(items)
        if not items:
            return None
        return data.draw(st.sampled_from(items), label=label)

    def _folders(self, device: str) -> list[str]:
        # A second admin's tree reaches this vault too; no client offers it.
        vault = self.devices[device].vault
        foreign = _foreign_trees(vault, vault.db.get_meta("root_node_id"))
        return [row["id"] for row in vault.db.fetchall("SELECT id, parent_id FROM nodes WHERE is_deleted = 0")
                if row["parent_id"] is not None and row["id"] not in foreign]

    def _entries(self, device: str, deleted: bool = False) -> list[str]:
        vault = self.devices[device].vault
        foreign = _foreign_trees(vault, vault.db.get_meta("root_node_id"))
        return [row["id"] for row in vault.db.fetchall(
            "SELECT id FROM entries WHERE is_deleted = ?", (1 if deleted else 0,)
        ) if row["id"] not in foreign]

    def _device(self, data) -> str:
        return data.draw(st.sampled_from(sorted(self.devices)), label="device")

    def _local(self, device: str, label: str, action) -> None:
        vault = self.devices[device].vault
        before = snapshot(vault)
        try:
            action(vault)
        except RuntimeError as exc:
            # R16-Z SM23c: a team write on a device holding the log's pin but
            # not the log yet is refused (INV-5); the way out is a pull (INV-7).
            if "not downloaded yet; pull it first" not in str(exc) or snapshot(vault) != before:
                raise
            self.log.append(f"{device}: {label} -> refused until a pull")
            return
        except ValueError as exc:
            # TL7: a tier-2 entry (server_lies dek_order makes one) keeps its
            # own key, which is not in the team log; into a team folder it is
            # refused, and nothing changes.
            if "tier-2 entry cannot be in a shared team folder" not in str(exc) or snapshot(vault) != before:
                raise
            self.log.append(f"{device}: {label} -> refused (tier 2 into a team folder)")
            return
        self.log.append(f"{device}: {label}")
        self._record_local_change(device, before, snapshot(vault))

    # ── local edits ──

    @rule(data=st.data())
    def create_folder(self, data):
        device = self._device(data)
        parent = self._pick(data, self._folders(device) + ["ROOT"], "parent")
        name = self._token("F")
        self._local(device, f"create folder {name} under {parent}",
                    lambda v: v.create_node(name, None if parent == "ROOT" else parent))

    @rule(data=st.data())
    def create_entry(self, data):
        device = self._device(data)
        folder = self._pick(data, self._folders(device), "folder")
        if folder is None:
            return
        name = self._token("E")
        self._local(device, f"create entry {name} in {folder}", lambda v: v.create_entry(
            folder, name, [{"key": "password", "value": name, "sensitive": True}]
        ))

    @rule(data=st.data())
    def edit_entry(self, data):
        device = self._device(data)
        entry = self._pick(data, self._entries(device), "entry")
        if entry is None:
            return
        name = self._token("E")
        self._local(device, f"edit entry {entry} -> {name}", lambda v: v.update_entry(
            entry, name=name, fields=[{"key": "password", "value": name, "sensitive": True}]
        ))

    @rule(data=st.data())
    def rename_folder(self, data):
        device = self._device(data)
        folder = self._pick(data, self._folders(device), "folder")
        if folder is None:
            return
        name = self._token("F")
        self._local(device, f"rename folder {folder} -> {name}", lambda v: v.rename_node(folder, name))

    @rule(data=st.data())
    def move_entry(self, data):
        device = self._device(data)
        entry = self._pick(data, self._entries(device), "entry")
        if entry is None:
            return
        self._change(device, entry, "move", data)

    @rule(data=st.data())
    def delete_entry(self, data):
        device = self._device(data)
        entry = self._pick(data, self._entries(device), "entry")
        if entry is None:
            return
        self._local(device, f"delete entry {entry}", lambda v: v.delete_entry(entry))

    @rule(data=st.data())
    def delete_folder(self, data):
        device = self._device(data)
        folder = self._pick(data, self._folders(device), "folder")
        if folder is None:
            return
        self._local(device, f"delete folder {folder}", lambda v: v.delete_node(folder))

    @rule(data=st.data())
    def restore_from_trash(self, data):
        device = self._device(data)
        items = trash.list_trash(self.devices[device].vault)
        if not items:
            return
        item = data.draw(st.sampled_from(items), label="trash item")
        restore = trash.restore_node if item["type"] == "folder" else trash.restore_entry
        self._local(device, f"restore {item['type']} {item['id']}", lambda v: restore(v, item["id"]))

    ENTRY_OPS = ("edit", "delete", "move")
    FOLDER_OPS = ("rename", "delete", "add entry", "add folder", "move")

    def _change(self, device: str, obj: str, op: str, data) -> None:
        vault = self.devices[device].vault
        is_entry = vault.db.fetchone("SELECT 1 FROM entries WHERE id = ?", (obj,)) is not None
        if op == "edit":
            name = self._token("E")
            action = lambda v: v.update_entry(  # noqa: E731
                obj, name=name, fields=[{"key": "password", "value": name, "sensitive": True}]
            )
        elif op == "rename":
            name = self._token("F")
            action = lambda v: v.rename_node(obj, name)  # noqa: E731
        elif op == "delete":
            action = (lambda v: v.delete_entry(obj)) if is_entry else (lambda v: v.delete_node(obj))
        elif op == "add entry":
            name = self._token("E")
            action = lambda v: v.create_entry(  # noqa: E731
                obj, name, [{"key": "password", "value": name, "sensitive": True}]
            )
        elif op == "add folder":
            name = self._token("F")
            action = lambda v: v.create_node(name, obj)  # noqa: E731
        else:  # move
            current = snapshot(vault)[obj][2]
            if is_entry:
                target = self._pick(data, [f for f in self._folders(device) if f != current], "target")
                if target is None:
                    return
                action = lambda v: v.move_entry(obj, target)  # noqa: E731
            else:
                below = self._subtree(device, obj)
                targets = [f for f in self._folders(device) + ["ROOT"] if f not in below and f != current]
                target = self._pick(data, targets, "target")
                if target is None:
                    return
                root = vault.db.get_meta("root_node_id")
                action = lambda v: v.move_node(obj, root if target == "ROOT" else target)  # noqa: E731
        self._local(device, f"{op} {obj}", action)

    def _subtree(self, device: str, node_id: str) -> set[str]:
        rows = self.devices[device].vault.db.fetchall(
            "WITH RECURSIVE s(id) AS (SELECT ? UNION ALL "
            "SELECT nodes.id FROM nodes JOIN s ON nodes.parent_id = s.id) SELECT id FROM s",
            (node_id,),
        )
        return {row["id"] for row in rows}

    @precondition(lambda self: len(self.devices) >= 2)
    @rule(data=st.data(), push_first=st.booleans())
    def concurrent_change(self, data, push_first):
        """Two devices change the same object before either has seen the other."""
        first, second = data.draw(
            st.lists(st.sampled_from(sorted(self.devices)), min_size=2, max_size=2, unique=True),
            label="devices",
        )
        shared = sorted(
            obj for obj in set(self._folders(first) + self._entries(first))
            & set(self._folders(second) + self._entries(second))
        )
        if not shared:
            return
        obj = data.draw(st.sampled_from(shared), label="object")
        is_entry = obj in self._entries(first)
        ops = self.ENTRY_OPS if is_entry else self.FOLDER_OPS
        for device in (first, second):
            if obj not in (self._entries(device) if is_entry else self._folders(device)):
                continue  # a folder delete on this device took it already
            self._change(device, obj, data.draw(st.sampled_from(ops), label=f"{device} op"), data)
            if push_first and device == first:
                self._push(first)

    # ── sync ──

    def _take_over_account_keys(self, device: str, abandon: bool) -> None:
        """The way out the device offers: the user types the account password."""
        dev = self.devices[device]
        password = self._account_password()
        journal = pending_store.key_change_journal(dev.vault.db)
        held_pk = bytes(dev.vault.keypair.encryption_pk)
        if abandon and "recovery_secret" in journal:
            raise AssertionError(
                f"{device}: an org recovery could only be abandoned with the password "
                "the user forgot\n" + self._trace()
            )
        try:
            if abandon:
                dev.client.abandon_pending_change(dev.vault, password)
            else:
                dev.client.adopt_rotated_key_material(dev.vault, password)
        except Exception as exc:
            what = "abandon its pending change" if abandon else "take the key change over"
            self.log.append(f"{device}: {what} raised {type(exc).__name__}: {exc}")
            if self.field_lie is not None and isinstance(exc, REFUSALS):
                # The server lies in a field the key change is read from (e.g. a
                # damaged RecoverResponse.encrypted_keypair): refusing is the
                # right answer; the next call without the lie takes it over.
                raise
            raise AssertionError(
                f"{device}: cannot {what} with the account password: {exc!r}\n" + self._trace()
            ) from exc
        dev.password = password
        # R12-N7e: a rotation the server lost goes out again under a new salt
        # of the typed password; the next takeover asks for it by that salt.
        self.salt_password[dev.vault.db.get_meta("argon2_salt")] = password
        self.log.append(f"{device}: {'abandoned own change, ' if abandon else ''}"
                        f"took the account keys over ({password})")
        if not abandon:
            # Review 10 follow-up (SecondAdminMachine, p503_sa2.log): a folder key
            # another admin made reaches this account only by an envelope, sealed
            # to the identity this device just left. The rotating device sealed it
            # again to the new one; the takeover pulls it next, as the desktop
            # dialog does (server_connect_dialog: adopt, then pull). Review 13
            # (06c2adf, replay 0): a password change too, whose folder keys the
            # changing device wrapped again under the new KEK.
            rotated = bytes(dev.vault.keypair.encryption_pk) != held_pk
            coverage_event("a takeover of a rotated identity pulls the envelopes sealed again" if rotated
                           else "a takeover of a password change pulls the keys wrapped again")
            self.takeover_unpulled.add(device)
            self._pull(device)

    def _command(self, device: str):
        """A new command on the device: the CLI-like ones start a new client."""
        dev = self.devices[device]
        if dev.per_command:
            dev.client = self._new_client(dev.vault)
        return dev

    def _call(self, device: str, method: str, **kwargs):
        """A sync call; a key change made elsewhere is taken over first."""
        for attempt in range(3):
            client = self.devices[device].client
            if method == "push":
                # What 'sezam push' does: it also finishes queued revocations.
                vault = self.devices[device].vault
                call = lambda: revocation.push_with_queued_revocations(vault, client)  # noqa: E731
            else:
                call = lambda: getattr(client, method)(**kwargs)  # noqa: E731
            try:
                return call()
            except KeyEpochStale:
                if attempt == 2:
                    raise
                self.log.append(f"{device}: {method} says the account keys changed")
                self._take_over_account_keys(device, abandon=False)
            except RuntimeError as exc:
                if attempt == 2 or "abandon-pending-change" not in str(exc):
                    raise
                self.log.append(f"{device}: {method} refused the pending change: {exc}")
                self._take_over_account_keys(device, abandon=True)

    def _push(self, device: str, failure: str | None = None) -> None:
        dev = self._command(device)
        before = _dirty_ids(dev.vault)
        undo = _fail_once(dev.client, "POST", "/api/sync", failure) if failure else None
        try:
            result = self._call(device, "push")
            errors = sorted({c.get("error") for c in result.get("conflicts") or [] if c.get("error")})
            self.log.append(f"{device}: push -> accepted {len(result.get('accepted') or [])}, "
                            f"conflicts {len(result.get('conflicts') or [])}"
                            + (f" {errors}" if errors else "")
                            + (" ROLLBACK WARNING" if result.get("rollback_warning") else ""))
            if result.get("rollback_warning"):
                self.resync_due.add(device)
            if result.get("rekey_waits"):
                # R16-Z SM26c: the log moved a folder of the batch on to a key
                # the server lost; it waits for the device holding that key.
                # Without one it is stuck for good.
                key = result["rekey_waits"]["dek_id"]
                holders = [name for name, other in self.devices.items() if name != device
                           and other.vault.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (key,))]
                assert holders, f"{device}: the re-key waits for key {key}, which no device holds\n" + self._trace()
                coverage_event("a re-key waits for the folder key a sibling holds")
                self.log.append(f"{device}: the re-key waits for {holders[0]}'s folder key {key}")
        except Exception as exc:
            if not (failure and _injected(exc)):
                if "full resync" in str(exc) or "full-resync" in str(exc):
                    # A push that pulls first (a pending re-key rebases on
                    # what the server holds) meets the same 410 as a pull.
                    self.log.append(f"{device}: push wants a full resync: {exc}")
                    self.resync_due.add(device)
                    return
                refused = getattr(self, "rekey_refused_in_settle", None)
                if refused is not None and "sezam abandon-rekey" in str(exc):
                    # Plan WP0 (b), R13 deep d9-sa92: the settle is the user who
                    # follows the way out a refusal names, as for the full
                    # resync's blocker (_full_resync). The batch "stays pending
                    # for the next sync": the first refusal waits for the next
                    # round; refused again, the user drops the re-key ('sezam
                    # abandon-rekey') and pushes. The settle still fails unless
                    # every view agrees with nothing pending and nothing lost.
                    if device not in refused:
                        refused.add(device)
                        self.log.append(f"{device}: push refused the re-key, it stays pending: {exc}")
                        return self._note_pushed(device, before)
                    coverage_event("the settle drops a re-key its push keeps refusing")
                    self.log.append(f"{device}: push refused the re-key again: {exc}")
                    # What the abandon drops the log must still give (checked
                    # once the settle converged: _check_the_abandon_dropped_no_access).
                    self.abandoned_access += [change for kind, change in rekey_batch(dev.vault.db).get(
                        "team_changes") or [] if kind == "access.set" and change.get("level") in ("read", "write")]
                    self.log.append(f"{device}: abandon re-key -> {abandon_pending_rekey(dev.client)}")
                    refused.discard(device)
                    self._observe(device)
                    return self._push(device)
                if self._recovery_lost_by_restore(device, exc):
                    # The documented way out (pending_states): another admin's
                    # 'sezam allow-key-reset', then the push goes through.
                    coverage_event("org recovery lost by a restore: key reset")
                    # An admin the machine does not model (the log names A alone).
                    for user in self.db._storage.get("users", []):
                        if user.get("username") == "admin":
                            user["key_reset_until"] = int(time.time() * 1000) + 600_000
                    self.log.append(f"{device}: the server lost its org recovery; "
                                    "another admin allowed a key reset")
                    return self._push(device)
                if self._waits_for_sibling_rotation(device, exc):
                    return
                if self._waits_for_lost_log(device, exc):
                    self._note_pushed(device, before)
                    return
                self.log.append(f"{device}: push raised {type(exc).__name__}: {exc}")
                raise AssertionError(f"{device}: push raised {exc!r}\n" + self._trace()) from exc
            self.log.append(f"{device}: push failed ({failure})")
        else:
            # What 'sezam push' does next while it can ask for the password:
            # register a saved org recovery, or say the server lacks one.
            notice = org_recovery_server.register_while_password_known(dev.vault, dev.password)
            if notice:
                self.log.append(f"{device}: push says: {notice}")
        finally:
            if undo:
                undo()
        self._note_pushed(device, before, undo)

    def _recovery_lost_by_restore(self, device: str, exc: Exception) -> bool:
        """A password reset by org recovery the server can no longer check:
        it was restored from a backup taken before the recovery was set up.
        A lone admin cannot get out of this alone (review e4cd15a #1)."""
        journal = pending_store.key_change_journal(self.devices[device].vault.db)
        return (
            "Replacing the key material needs" in str(exc)
            and "recovery_secret" in journal
            and not self._org_recovery_usable()
        )

    def _rotation_the_log_waits_for(self, skip: str | None = None) -> str | None:
        """The admin device holding an identity rotation of the account that
        the server lost (restored from a backup), named by that device's copy
        of the log or still pending there, while the server signs the account
        in with another key (review e443cbc R15, #429: a backup from before
        two rotations came back). Until that device puts the log back and its
        rotation goes out again, the account's other devices are refused as
        retired and members cannot check the account's objects signed before
        it; they wait, fail-closed."""
        from sezam.vault.team_log_local import TeamLogMismatch

        user_id = self.devices["A"].vault.db.get_meta("user_id")
        account = next((u for u in self.db._storage.get("users", []) if u.get("id") == user_id), None)
        if account is None:
            return None
        server_key = bytes(account.get("signing_pk") or b"").hex()
        for name, dev in sorted(self.devices.items()):
            if name == skip:
                continue
            held = dev.vault.keypair.signing_pk.hex()
            if held == server_key:
                continue
            journal = dev.client._pending_identity()
            if journal is not None and journal["identity"].get("new_signing_pk") == held:
                return name
            try:
                state = dev.client.team_state()
            except TeamLogMismatch:
                continue
            member = state.members.get(user_id) if state is not None else None
            if member is not None and member.active and member.signing_pk == held:
                return name
        return None

    def _waits_for_sibling_rotation(self, device: str, exc: Exception) -> bool:
        """The server refuses this device's key as retired by the log while a
        sibling holds the rotation the log waits for. Without such a sibling
        the refusal is a lock-out."""
        if not isinstance(exc, ServerError) or "identity_key_retired" not in str(exc):
            return False
        sibling = self._rotation_the_log_waits_for(skip=device)
        if sibling is None:
            return False
        coverage_event("a device waits for a sibling's rotation the log names")
        self.log.append(f"{device}: waits for {sibling}'s identity rotation (key retired by the log)")
        return True

    def _waits_for_lost_log(self, device: str, exc: Exception) -> bool:
        """Only a machine with a team log has one the server can lose."""
        return False

    def _waits_for_full_resync(self, device: str, exc: Exception) -> bool:
        """R13 deep d12-tl1: a device that holds the rollback flag does nothing
        that needs a pull first; the refusal names the full resync, as its
        pull's does (_pull). The settle runs it and fails while it is due."""
        if "--full-resync" not in str(exc) or self.devices[device].vault.db.get_meta(SERVER_ROLLBACK_META) is None:
            return False
        coverage_event("a device that saw the server go back is refused until its full resync")
        self.log.append(f"{device}: refused until its full resync: {exc}")
        self.resync_due.add(device)
        return True

    def _lie_refused(self, exc: Exception) -> bool:
        """While the server lies in a field (server_lies_in_a_field), refusing
        is the right answer.

        Review f474fc4 R18-M10 (deep case 8): the lie in VerifyResponse.token
        holds for every login of the rule, the takeover's own one too. The
        client logs in again once on 401 token_invalid, gets the lie again,
        and the server's 401 stands; the next login without the lie works.
        The takeover's pull turned that refusal into a crash."""
        return self.field_lie is not None and isinstance(exc, REFUSALS)

    def _note_pushed(self, device: str, before: set[str], undo=None) -> None:
        """After a step that pushed: what the server holds now."""
        dev = self.devices[device]
        snap = self._observe(device)
        # A lost reply: the server took these, the device does not know it yet.
        landed = {a["id"] for a in ((undo.fired.get("reply") or {}).get("accepted") or [])} if undo else set()
        for obj in (before - _dirty_ids(dev.vault)) | (landed & before):
            if obj in snap:
                self._sent(device, obj)
                self.server_known[obj] = self._closure(obj, snap[obj], sent_only=True)

    def _pull(self, device: str, failure: str | None = None) -> None:
        dev = self._command(device)
        undo = _fail_once(dev.client, "GET", "/api/sync", failure) if failure else None
        try:
            result = self._call(device, "pull")
            self.log.append(f"{device}: pull -> {result.get('pulled')}"
                            + (" ROLLBACK WARNING" if result.get("rollback_warning") else ""))
        except Exception as exc:
            if not (failure and _injected(exc)):
                if "full resync" in str(exc) or "full-resync" in str(exc):
                    # 410 after GC or a server seen going back: the way out
                    # the user is told about is a full resync.
                    self.log.append(f"{device}: pull wants a full resync: {exc}")
                    self.resync_due.add(device)
                    return
                if self._waits_for_sibling_rotation(device, exc) or self._waits_for_lost_log(device, exc):
                    return
                if self._lie_refused(exc):
                    raise  # server_lies_in_a_field records the refusal
                self.log.append(f"{device}: pull raised {type(exc).__name__}: {exc}")
                raise AssertionError(f"{device}: pull raised {exc!r}\n" + self._trace()) from exc
            self.log.append(f"{device}: pull failed ({failure})")
            return
        finally:
            if undo:
                undo()
        if not result.get("rollback_warning"):
            self.takeover_unpulled.discard(device)
        snap = self._observe(device)
        if result.get("rollback_warning"):
            self.resync_due.add(device)
            return
        self._note_pulled(device, snap)

    def _note_pulled(self, device: str, snap: dict) -> None:
        """After a pull: what the device holds sent is what the server has."""
        dev = self.devices[device]
        dirty = _dirty_ids(dev.vault)
        conflicts = {c["id"] for c in dev.client.get_pull_conflicts()}
        for obj, state in snap.items():
            if obj not in dirty and obj not in conflicts:
                self.server_known[obj] = self._closure(obj, state, sent_only=True)

    def _resolve(self, device: str, obj: str, keep: str) -> None:
        dev = self._command(device)
        known_before = set(self.knowledge[device])
        before = snapshot(dev.vault)
        pending = pending_store.rekey_batch(dev.vault.db)
        if obj in pending.get("object_ids", []):
            # Refused by design ("push it first, or drop the re-key"); settle
            # pushes first and checks the re-key ends and the conflict goes.
            with pytest.raises(RuntimeError, match="pending re-key"):
                dev.client.resolve_conflict(obj, keep)
            coverage_event("resolve refused during pending re-key")
            self.log.append(f"{device}: resolve {obj} refused (pending re-key)")
            return
        dev.client.resolve_conflict(obj, keep)
        self.log.append(f"{device}: resolve {obj} keep {keep}")
        if keep == "server":
            after = self._observe(device)
            lost = {e for e in known_before if self.events[e].obj == obj}
            self.traced |= lost - self._kept_server_copy(obj, after.get(obj))
        else:
            server = self.server_known.get(obj, set())
            self.traced |= {e for e in server if self.events[e].obj == obj} - known_before
            self.knowledge[device] |= server
            after = snapshot(dev.vault)
            self._event(device, obj, after[obj], "write")
            for other, state in after.items():
                if other != obj and before.get(other) != state:
                    self._event(device, other, state, "write")

    @rule(data=st.data(), failure=st.sampled_from([None, None, "before", "after"]))
    def push(self, data, failure):
        self._push(self._device(data), failure)

    @rule(data=st.data(), failure=st.sampled_from([None, None, "after"]))
    def pull(self, data, failure):
        self._pull(self._device(data), failure)

    @rule(data=st.data())
    def resolve_conflicts(self, data):
        device = self._device(data)
        for conflict in self.devices[device].client.get_pull_conflicts():
            keep = data.draw(st.sampled_from(["local", "server"]), label="keep")
            self._resolve(device, conflict["id"], keep)

    @rule(data=st.data())
    def full_resync(self, data):
        self._full_resync(self._device(data))

    def _full_resync(self, device: str, lie=None) -> bool | None:
        """``lie`` changes every page the server answers the resync with."""
        client = self._command(device).client
        blocker = client.full_resync_blocker()
        if blocker:
            # As 'sezam pull --full-resync': the refusal first puts back the
            # team log the server lost (R13 reseed-authority, log_put_back).
            with pytest.raises(RuntimeError):  # the blocker (or a KEK not current)
                client.full_resync(confirmed=True)
        if blocker and device in self.resync_due and "abandon-rekey" in blocker:
            # The pending re-key cannot go out (its rebase needs the pull that
            # wants the full resync): the way out the message names.
            self.log.append(f"{device}: full resync refused: {blocker}")
            self.log.append(f"{device}: abandon re-key -> {abandon_pending_rekey(client)}")
            blocker = client.full_resync_blocker()
        if blocker:
            self.log.append(f"{device}: full resync refused: {blocker}")
            return
        undo = _tamper_once(client, "GET", "/api/sync", lie, every=True) if lie else None
        try:
            result = self._call(device, "full_resync", confirmed=True)
        except REFUSALS as exc:
            if lie is None and (self._waits_for_sibling_rotation(device, exc) or self._waits_for_lost_log(device, exc)):
                return None
            if lie is None:
                self.log.append(f"{device}: full resync raised {type(exc).__name__}: {exc}")
                raise AssertionError(f"{device}: full resync raised {exc!r}\n" + self._trace()) from exc
            # A lying server may make the resync refuse; it is rolled back and
            # stays due (the caller checks the lie changed something).
            self.log.append(f"{device}: full resync refused the lie: {exc}")
            return False
        except Exception as exc:
            self.log.append(f"{device}: full resync raised {type(exc).__name__}: {exc}")
            raise AssertionError(f"{device}: full resync raised {exc!r}\n" + self._trace()) from exc
        finally:
            if undo:
                undo()
        self.log.append(f"{device}: full resync")
        # Step 4 of the recovery as the admin reads it: the 'sezam grant-access'
        # lines the full resync printed (TeamLogMachine shares them again).
        self.listed_lost_grants = getattr(self, "listed_lost_grants", {})
        for grant in (result or {}).get("lost_grants") or []:
            self.listed_lost_grants[(device, grant["folder"], grant["user_id"])] = (
                grant["access_level"], getattr(self, "reseeding", False))
        self._exported_by_full_resync(device)
        self.resync_due.discard(device)
        self.takeover_unpulled.discard(device)
        self._observe(device)
        return True

    # ── keys: password change and identity rotation ──

    def _key_change(self, device: str, rotate: bool, failure: str | None) -> None:
        """What 'sezam change-password' / 'sezam rotate-identity' do."""
        dev = self._command(device)
        what = "rotate identity" if rotate else "change password"
        new = dev.password if rotate else self._token("pw-") + "-Sezam!"
        try:
            dev.client.prepare_key_change()
        except RuntimeError as exc:
            # The CLI stops here ("password was not changed"); the next sync
            # shows the user the way on.
            self.log.append(f"{device}: {what} not started, sync failed: {exc}")
            if "full-resync" in str(exc):
                self.resync_due.add(device)
            # Its pull may have run before the failure: what the device now
            # holds is known to its next writes.
            self._observe(device)
            return
        self._observe(device)
        old_signer = SigningKey(bytes(dev.vault.keypair.to_nacl_signing_key()))
        try:
            proof = dev.vault.change_password(dev.password, new, rotate_identity=rotate)
        except (ValueError, RuntimeError) as exc:
            self.log.append(f"{device}: {what} refused: {exc}")
            return
        if rotate:
            self.leaked_signers.append((dev.vault.db.get_meta("user_id"), old_signer))
        proof[:] = b"\x00" * len(proof)
        self.salt_password[dev.vault.db.get_meta("argon2_salt")] = new
        dev.password = new
        # The keypair may be new; the CLI builds its client after the change.
        dev.client = self._new_client(dev.vault)
        self.log.append(f"{device}: {what}" + ("" if rotate else f" -> {new}"))
        self._push(device, failure)

    @rule(data=st.data(), failure=st.sampled_from([None, None, "before", "after"]))
    def change_password(self, data, failure):
        self._key_change(self._device(data), False, failure)

    @rule(data=st.data(), failure=st.sampled_from([None, None, "before", "after"]))
    def rotate_identity(self, data, failure):
        self._key_change(self._device(data), True, failure)

    # ── teams: a second user, shared folders, revocation and its re-key ──

    def _invite_member(self, device: str) -> None:
        """'sezam invite' on an admin device, the member registers, the admin approves."""
        name = self._token("m")
        invitation = self._call(device, "create_invitation")
        vault = Vault.create(self.tmp / f"member_{name}", PASSWORD, PARAMS)
        vault.db.set_meta("username", name)
        poll = cli._poll_for_approval
        cli._poll_for_approval = lambda *a, **k: None
        try:
            cli._server_register_and_upload(
                self.url, vault, PASSWORD, is_bootstrap=False,
                invitation_token=invitation["invitation_token"], genesis_hash=invitation.get("genesis_hash"),
            )
        finally:
            cli._poll_for_approval = poll
        user_id = vault.db.get_meta("user_id")
        self.members[user_id] = Member(name, user_id, bytes(vault.keypair.encryption_sk), vault)
        self.knowledge[name] = set()
        self._call(device, "approve_user", user_id=user_id)
        self.log.append(f"{device}: invite member {name} ({user_id}), approved")

    def _member_status(self, user_id: str) -> str | None:
        return next(
            (u.get("status") for u in self.db._storage.get("users", []) if u.get("id") == user_id), None
        )

    def _active_members(self) -> list[str]:
        return [u for u in sorted(self.members) if self._member_status(u) == "active"]

    def _note_removals_that_landed(self) -> None:
        """R12 seed 120504 (TL-f on fd932f1): a removal the revoke could not
        send ('Removal stays queued', RekeyPending) goes with a later push and
        the server revokes the account then, after the revoke rule looked.
        Capability run 1060: the removal counts once the server's log holds its
        signed member.remove; the server's own 'revoked' status alone is none."""
        rows = sorted(self.db._storage.get("team_log", []), key=lambda r: r["seq"])
        if not rows:
            return
        try:
            state = teamlog.replay([{"body": r["body"], "sig": r["sig"]} for r in rows])
        except teamlog.TeamLogError:
            return
        self.revoked |= {u for u in self.members if u in state.members and not state.members[u].active}

    @precondition(lambda self: len(self.members) < MAX_MEMBERS)
    @rule(data=st.data())
    def invite_member(self, data):
        self._invite_member(self._device(data))

    @rule(data=st.data(), access=st.sampled_from(["read", "write"]))
    def grant(self, data, access):
        """The admin shares a folder with a member (team dialog / 'sezam grant')."""
        device = self._device(data)
        member = self._pick(data, self._active_members(), "member")
        folder = self._pick(data, self._folders(device), "folder")
        if member is None or folder is None:
            return
        self._grant(device, member, folder, access)

    def _grant(self, device: str, member: str, folder: str, access: str) -> None:
        dev, name = self.devices[device], self.members[member].name
        before = _dirty_ids(dev.vault)
        try:
            revocation.grant_member(
                dev.vault, dev.client, member, folder, access, confirm_fingerprint=lambda _fp: True
            )
        except (ValueError, RuntimeError) as exc:
            self.log.append(f"{device}: grant {folder} to {name} not done: {exc}")
            if _GRANT_DEFERRED in str(exc):
                # Review 3662a06 (deep run): the push failed, but the envelope is
                # sealed locally and goes with the next push - the grant stands.
                self._note_granted(member, folder, access)
        else:
            self._note_granted(member, folder, access)
            self.log.append(f"{device}: grant {folder} ({access}) to {name}")
        self._note_pushed(device, before)

    def _note_granted(self, member: str, folder: str, access: str) -> None:
        self.granted[member].add(folder)
        if access == "write":
            self.write_granted[member].add(folder)

    @rule(data=st.data(), failure=st.sampled_from([None, "before", "after"]))
    def revoke(self, data, failure):
        """'sezam revoke-user': revoked on the server, then the folders re-keyed
        (an injected push failure leaves the re-key pending)."""
        device = self._device(data)
        member = self._pick(data, self._active_members(), "member")
        if member is None:
            return
        dev, name = self.devices[device], self.members[member].name
        before, waited = _dirty_ids(dev.vault), self._removals_that_wait([device])
        undo = _fail_once(dev.client, "POST", "/api/sync", failure) if failure else None
        try:
            count = revocation.revoke_member(dev.vault, dev.client, member)
            self.log.append(f"{device}: revoke {name} -> re-keyed {count}")
        except RuntimeError as exc:  # RekeyPending, or the server call failed
            self.log.append(f"{device}: revoke {name}: {type(exc).__name__}: {exc}")
            if member in self._removals_that_wait([device]) - waited:
                [told] = [s for s in pending_states(dev.vault) if s.key == "queued_revocations"]
                assert member in str(exc) and "stays queued" in str(exc) and (
                    member in told.summary and "'sezam push'" in told.resolve), (
                    f"{device}: the removal of {name} waits and the user is not told: {exc} / {told}\n" + self._trace())
                self.removals_ordered.add(member)
        finally:
            if undo:
                undo()
        if self._member_status(member) == "revoked":
            self.revoked.add(member)
        self.log.append(f"   {name} is {self._member_status(member)} on the server")
        self._note_pushed(device, before, undo)

    def _removals_that_wait(self, devices) -> set[str]:
        """Members whose signed removal waits on one of these desktops."""
        return {data["user_id"] for device in devices
                for kind, data in self.devices[device].client.pending_team_changes() if kind == "member.remove"}

    def _member_rekey_pending(self) -> list[str]:
        """Devices with a pending member re-key (an identity rotation waits the same
        way, but its way out is 'sezam abandon-pending-change')."""
        return sorted(
            name for name, dev in self.devices.items()
            if (pending := (pending_store.rekey_batch(dev.vault.db) or None))
            and not pending.get("identity_rotation")
        )

    @precondition(lambda self: self._member_rekey_pending())
    @rule(data=st.data())
    def delete_during_rekey(self, data):
        """An item of a re-keyed folder deleted while the re-key waits (review
        d150605 #2: a random delete seldom lands there before the next push)."""
        device = data.draw(st.sampled_from(self._member_rekey_pending()), label="device")
        pending = pending_store.rekey_batch(self.devices[device].vault.db)
        rekeyed = set(pending.get("object_ids") or [])
        item = self._pick(data, [("entry", e) for e in self._entries(device) if e in rekeyed]
                          + [("folder", f) for f in self._folders(device) if f in rekeyed], "item")
        if item is None:
            return
        kind, obj_id = item
        coverage_event(f"delete {kind} during pending re-key")
        self._local(device, f"delete {kind} {obj_id} (re-key pending)",
                    lambda v: v.delete_entry(obj_id) if kind == "entry" else v.delete_node(obj_id))

    @precondition(lambda self: self._member_rekey_pending())
    @rule(data=st.data())
    def abandon_rekey(self, data):
        """'sezam abandon-rekey', the way out 'sezam status' offers for a stuck re-key."""
        device = data.draw(st.sampled_from(self._member_rekey_pending()), label="device")
        db = self.devices[device].vault.db
        if self.made_up and db.fetchone(
            f"SELECT 1 FROM access_envelopes WHERE user_id IN ({','.join('?' * len(self.made_up))})",
            tuple(self.made_up),
        ):
            # Review a159e97 H1: her envelope must not be granted again.
            coverage_event("abandon re-key with a made-up member's envelope")
        try:
            try:
                result = abandon_pending_rekey(self.devices[device].client)
            except KeyEpochStale:
                # R16-N9: another device rotated the account keys; as for
                # 'sezam abandon-rekey', the user takes them over, then drops.
                self.log.append(f"{device}: abandon re-key says the account keys changed")
                self._take_over_account_keys(device, abandon=False)
                if device not in self._member_rekey_pending():
                    self.log.append(f"{device}: the take-over closed the re-key")
                    self._observe(device)
                    return
                result = abandon_pending_rekey(self.devices[device].client)
        except AssertionError:
            raise
        except Exception as exc:
            self.log.append(f"{device}: abandon re-key raised {type(exc).__name__}: {exc}")
            raise AssertionError(f"{device}: abandon re-key raised {exc!r}\n" + self._trace()) from exc
        self.log.append(f"{device}: abandon re-key -> {result}")
        self._observe(device)

    # ── member desktops: what is shared with a member, synced on their vault ──

    def _member_snap(self, member: Member) -> dict[str, tuple]:
        """The member vault in the admins' terms (the admin root is 'ROOT').
        A copy it cannot open (a key it never got) is left out here; what it
        must open is checked by _check_member_desktops."""
        admin_root = self.devices[sorted(self.devices)[0]].vault.db.get_meta("root_node_id")
        return {
            obj: (alive, name, "ROOT" if parent == admin_root else parent)
            for obj, (alive, name, parent) in snapshot(member.vault).items()
            if not name.startswith("<unreadable")
        }

    def _member_sync(self, user_id: str) -> None:
        """'sezam sync' on the member's desktop; a conflict keeps the server copy."""
        member = self.members[user_id]
        client = self._new_client(member.vault)
        status = self._member_status(user_id)
        before = _dirty_ids(member.vault)
        # Every key the account really had: a rotation whose push failed leaves
        # the devices on a newer key than the one the server holds.
        admin_keys = {bytes(dev.vault.keypair.encryption_pk) for dev in self.devices.values()} | self.admin_pks
        resync = False
        try:
            for attempt in range(4):
                try:
                    if resync:
                        # Its signature checks can meet the admin's rotated key too.
                        client.full_resync(confirmed=True)
                        client = self._new_client(member.vault)
                        resync = False
                        self._exported_by_full_resync(member.name)
                    if self._is_admin(user_id):
                        # 'sezam push' on an admin desktop: it also re-keys the
                        # folders of the members it revoked (their queue).
                        pushed = revocation.push_with_queued_revocations(member.vault, client)
                    else:
                        pushed = client.push()
                    pulled = client.pull()
                    if pulled.get("rollback_warning"):
                        raise RuntimeError(f"full resync: {pulled['rollback_warning']}")
                    if pulled.get("key_changes"):
                        # R18-M8: the pull came in without what the changed key
                        # signed; 'sezam pull' asks about the change, as here.
                        raise pulled["key_changes"][0]
                    break
                except TofuKeyChangeError as change:
                    # The admin rotated their identity: the member checks the new
                    # fingerprint with them (as 'sezam pull' asks) and accepts it -
                    # only if it is the admin's real key.
                    if attempt == 3 or bytes(change.encryption_pk) not in admin_keys:
                        raise
                    coverage_event("member accepts a rotated admin key")
                    client.confirm_tofu_key_change(change, change.new_fingerprint)
                    self.log.append(f"{member.name}: accepted the admin's new key {change.new_fingerprint}")
                except RuntimeError as exc:
                    # GC past its checkpoint or a restored server: the way out
                    # the member is told about ('sezam pull --full-resync').
                    if attempt == 3 or "full resync" not in str(exc) and "full-resync" not in str(exc):
                        raise
                    coverage_event("member full resync")
                    self.log.append(f"{member.name}: full resync ({exc})")
                    resync = True
        except Exception as exc:
            if status == "active":
                self.log.append(f"{member.name}: sync raised {type(exc).__name__}: {exc}")
                raise AssertionError(f"{member.name}: sync raised {exc!r}\n" + self._trace()) from exc
            coverage_event(f"member sync refused ({status})")
            self.log.append(f"{member.name}: sync refused ({status}): {exc}")
            return
        errors = sorted({f"{c.get('id')}: {c.get('error') or c.get('reason')}" for c in pushed.get("conflicts") or []})
        self.log.append(f"{member.name}: sync -> pushed {len(pushed.get('accepted') or [])}, "
                        f"conflicts {len(pushed.get('conflicts') or [])}, pulled {pulled.get('pulled')}"
                        + (f" {errors}" if errors else ""))
        snap = self._learn(member.name, self._member_snap(member))
        # Only what it sent: a copy moved out of the share stays here as it was.
        for obj in before - _dirty_ids(member.vault):
            if obj in snap:
                self._sent(member.name, obj)
                self.server_known[obj] = self._closure(obj, snap[obj], sent_only=True)
        for conflict in client.get_pull_conflicts():
            obj = conflict["id"]
            known_before = set(self.knowledge[member.name])
            client.resolve_conflict(obj, "server")
            self.log.append(f"{member.name}: resolve {obj} keep server")
            after = self._learn(member.name, self._member_snap(member))
            lost = {e for e in known_before if self.events[e].obj == obj}
            self.traced |= lost - self._kept_server_copy(obj, after.get(obj))

    def _member_desktops(self, active: bool = True) -> list[str]:
        return [u for u, m in sorted(self.members.items())
                if m.vault is not None and (not active or self._member_status(u) == "active")]

    @precondition(lambda self: self._member_desktops(active=False))
    @rule(data=st.data())
    def member_sync(self, data):
        self._member_sync(data.draw(st.sampled_from(self._member_desktops(active=False)), label="member"))

    @rule(data=st.data(), op=st.sampled_from(["add folder", "add entry", "edit"]))
    def member_write(self, data, op):
        """The member works in their own folders on their desktop (the desktop
        has no view of folders shared with them: those stay unreadable here)."""
        user_id = self._pick(data, self._member_desktops(), "member")
        if user_id is None:
            return
        member = self.members[user_id]
        snap = self._member_snap(member)
        own = [o for o, s in snap.items() if s[0] and member.vault.db.fetchone(
            "SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 0", (o,))]
        name = self._token("E" if op != "add folder" else "F")
        fields = [{"key": "password", "value": name, "sensitive": True}]
        if op == "add folder":
            target = "ROOT"
            action = lambda v: v.create_node(name)  # noqa: E731
        elif op == "edit":
            target = self._pick(data, [o for o, s in snap.items() if s[0] and s[2] in own
                                       and member.vault.db.fetchone("SELECT 1 FROM entries WHERE id = ?", (o,))],
                                "entry")
            action = lambda v: v.update_entry(target, name=name, fields=fields)  # noqa: E731
        else:
            target = self._pick(data, own, "folder")
            action = lambda v: v.create_entry(target, name, fields)  # noqa: E731
        if target is None:
            return
        try:
            action(member.vault)
        except (ValueError, RuntimeError, PermissionError) as exc:
            self.log.append(f"{member.name}: {op} {target} refused: {exc}")
            return
        self.log.append(f"{member.name}: {op} {target} -> {name}")
        self._record_local_change(member.name, snap, self._member_snap(member))

    def _check_member_desktops(self) -> None:
        """An active member's desktop syncs, and what the member wrote there
        reached the server: nothing stays unsent once the sync settled."""
        def served() -> set[tuple]:
            return {(o["id"], o["version"]) for o in self.db._storage["vault_objects"]}
        before = served()
        for user_id in self._member_desktops():
            member = self.members[user_id]
            for _ in range(2):
                self._member_sync(user_id)
            # The member's own root and what is below it stay on this desktop:
            # the server lets no member make a top-level folder (write_acl
            # denied (top-level)), and without an envelope for the admins'
            # root the desktop does not adopt it (idea #24).
            root = member.vault.db.get_meta("root_node_id")
            on_server = {o["id"] for o in self.db._storage["vault_objects"]}
            local_only = set()
            # An admin may make top-level folders: their whole tree goes up.
            if root and root not in on_server and not self._is_admin(user_id):
                local_only = {r["id"] for r in member.vault.db.fetchall(
                    "WITH RECURSIVE t(id) AS (SELECT ? UNION SELECT n.id FROM nodes n JOIN t "
                    "ON n.parent_id = t.id) SELECT id FROM t UNION SELECT e.id FROM entries e "
                    "JOIN t ON e.node_id = t.id", (root,))}
                coverage_event("member desktop keeps its own root local")
            unsent = _dirty_ids(member.vault) - local_only
            if unsent:
                coverage_event("member desktop keeps unsent items")
            else:
                coverage_event("member desktop settled")
            assert not unsent, (
                f"member {member.name}'s desktop never sent {sorted(unsent)}\n" + self._trace()
            )
            self._end_the_wait_for_collected_deletes(user_id)
            # Review 7c10379 (state machine: the second admin gets stuck): a
            # revocation of a member whose folders another admin shared stayed
            # queued on this desktop for good. (Unsent changes are checked above,
            # with the member's own root that stays local.)
            # 'shared_before_team_log' only tells the member why a folder shared
            # in this log-less org does not open here (see member_write): it is
            # waiting on an admin's 'sezam team-log init', not a stuck sync.
            states = pending_states(member.vault)
            if any(s.key == "shared_before_team_log" for s in states):
                coverage_event("member desktop told a folder needs the team log")
            waiting = {s.key: s.summary for s in states
                       if s.key not in ("unpushed", "shared_before_team_log") and s.key not in self.ADVISORY}
            assert not waiting, f"member {member.name}'s desktop keeps waiting: {waiting}\n" + self._trace()
        if served() != before:
            # R13 i9 (d12-sa1): an item only this member still held waited for
            # the admin's re-key and went out just now. The checks after this
            # one hold every device to it, so the admin's devices pull it.
            coverage_event("admin devices pull what a member sent last")
            for device in sorted(self.devices):
                self._pull(device)

    def _end_the_wait_for_collected_deletes(self, user_id: str) -> None:
        """Without a team log no key is retired (TeamLogMachine)."""

    def _is_admin(self, user_id: str) -> bool:
        """Admin in this member's own copy of the log (INV-1: never the
        server's users.is_admin, a cache)."""
        rows = self.members[user_id].vault.db.fetchall("SELECT body, sig FROM team_log ORDER BY seq")
        try:
            return bool(rows) and teamlog.is_admin(
                teamlog.replay([{"body": r["body"], "sig": r["sig"]} for r in rows]), user_id)
        except teamlog.TeamLogError:
            return False

    # ── org recovery (Shamir): the password is forgotten ──

    @precondition(lambda self: self.org is None)
    @rule(data=st.data())
    def setup_org_recovery(self, data):
        """'sezam org-recovery-setup -t 2 -n 3' on an admin device."""
        device = self._device(data)
        dev = self.devices[device]
        try:
            setup = org_recovery_server.setup_and_register(dev.vault, dev.password, 2, 3)
        except RuntimeError as exc:
            self.log.append(f"{device}: org recovery setup refused: {exc}")
            return
        secret = reconstruct_secret(setup.shares[:2])
        signing_pk = bytes(org_recovery_signing_key(secret).verify_key)
        self.org = (device, list(setup.shares), signing_pk)
        self.log.append(f"{device}: org recovery set up (registered: {setup.registered}"
                        + (f", {setup.error}" if setup.error else "") + ")")

    def _org_recovery_usable(self) -> bool:
        """The server checks the reset proof against the recovery key it holds:
        a restore from a backup taken before the setup forgot it."""
        if self.org is None or self.org[0] not in self.devices:
            return False
        # The server's current recovery: the stored blob or the key (and wrap)
        # the team log names. A stale one wraps the KEK of an older password.
        vault = self.devices[self.org[0]].vault
        try:
            status = org_recovery_server._client(vault)._request(
                "GET", "/api/org-recovery/status", auth=True) or {}
        except KeyEpochStale:
            # Another device of the account rotated its keys: this one asks
            # for the account password before it talks to the server again
            # (its next sync takes them over), so it cannot tell yet.
            return False
        return (
            bool(status.get("configured")) and not status.get("stale")
            and status.get("recovery_signing_pk") == self.org[2].hex()
        )

    def _check_org_recovery_told(self) -> None:
        """After settle the shares handed out work on the server, or the
        device tells the admin they do not (while the password is known)."""
        if self.org is None or self.org[0] not in self.devices or self._org_recovery_usable():
            return
        vault = self.devices[self.org[0]].vault
        issue = org_recovery_server.registration_issue(vault)
        stale = vault.db.get_meta("org_recovery_stale") == "1"
        coverage_event(f"org recovery not on the server: {issue or ('stale' if stale else 'silent')}")
        assert issue is not None or stale, (
            f"{self.org[0]}: the server lacks the org recovery the admin was given, "
            "and nothing says so\n" + self._trace()
        )

    def _org_recovery(self, failure: str | None) -> None:
        """'sezam org-recovery' with two of the three shares, then its push."""
        device, shares, _pk = self.org
        dev = self.devices[device]
        new = self._token("pw-") + "-Sezam!"
        rekey_pending = device in self._member_rekey_pending()
        if rekey_pending:
            coverage_event("org recovery with pending re-key")
        coverage_event("org recovery")
        self.log.append(f"{device}: org recovery -> {new}"
                        + (" (member re-key pending)" if rekey_pending else ""))
        dev.vault.lock()
        try:
            dev.vault.org_recovery(shares[:2], new)
        except Exception as exc:
            self.log.append(f"{device}: org recovery raised {type(exc).__name__}: {exc}")
            raise AssertionError(
                f"{device}: org recovery raised {exc!r}; the old password is forgotten\n" + self._trace()
            ) from exc
        self.salt_password[dev.vault.db.get_meta("argon2_salt")] = new
        dev.password = new
        dev.client = self._new_client(dev.vault)
        self._observe(device)
        self._push(device, failure)

    @precondition(lambda self: self._org_recovery_usable())
    @rule(failure=st.sampled_from([None, None, "before", "after"]))
    def org_recovery(self, failure):
        self._org_recovery(failure)

    @precondition(lambda self: self._org_recovery_usable() and self.org[0] in self._member_rekey_pending())
    @rule(failure=st.sampled_from([None, "before", "after"]))
    def org_recovery_during_rekey(self, failure):
        """The same while a member re-key waits on that device (review 526419e V4)."""
        self._org_recovery(failure)

    @precondition(lambda self: self.org is not None and self.org[0] in self.devices)
    @rule()
    def server_lies_about_org_recovery(self):
        """Review e443cbc #428 (INV-3): /api/org-recovery/status is unsigned.
        Through one push and unlock of the device that set org recovery up it
        names another recovery key of this admin. That may keep the device's
        setup from the server (withholding), never take its recovery key: the
        shares handed out still open the vault on it."""
        device = self.org[0]
        dev = self._command(device)
        user_id = dev.vault.db.get_meta("user_id")
        made_up = os.urandom(32).hex()
        real = SyncClient._request

        def lying(client, method, path, *args, **kwargs):
            resp = real(client, method, path, *args, **kwargs)
            if method == "GET" and path == "/api/org-recovery/status":
                coverage_event("server names another org recovery key of the admin")
                return {**(resp or {}), "configured": True, "created_by": user_id,
                        "recovery_signing_pk": made_up, "stale": False}
            return resp
        SyncClient._request = lying
        try:
            self.log.append(f"server: names another org recovery key to {device}")
            self._push(device)
            org_recovery_server.register_while_password_known(dev.vault, dev.password)
        finally:
            SyncClient._request = real
        assert dev.vault.db.get_meta("org_recovery_signing_pk") == self.org[2].hex(), (
            f"{device} dropped its org recovery key on the server's unsigned word\n" + self._trace())

    @rule(data=st.data(), kind=st.sampled_from(["dek", "envelope", "dek_archive", "node", "entry", "parent"]))
    def server_withholds(self, data, kind):
        """Review 7c10379: the server leaves every object of one kind out of a
        pull and sends the rest - a folder before its key, an entry before
        its folder, a re-key without its archive. The checkpoint it sends
        stops before the first object it held back, so the next (honest)
        pull brings it. The device may refuse; it must not crash, change its
        keys or relabel a DEK, and the next settle finds nothing lost."""
        device = self._device(data)
        dev = self._command(device)
        db = dev.vault.db
        withheld: list[dict] = []

        def held_back(obj: dict, objects: list) -> bool:
            if kind != "parent":
                return obj.get("object_type") == kind
            # Review a159e97 H2: only the folders something in the reply sits
            # in, so the writes below them arrive without their parent.
            return obj.get("object_type") == "node" and any(
                o.get("parent_ref") == obj.get("id") and o.get("object_type") in ("node", "entry")
                for o in objects
            )

        def withhold(reply):
            objects = reply.get("objects") or []
            held = [o for o in objects if held_back(o, objects)]
            withheld.extend(held)
            seqs = [o["commit_seq"] for o in withheld if isinstance(o.get("commit_seq"), int)]
            if not seqs or reply.get("has_more"):
                withheld.clear()
                return reply
            held_ids = {id(o) for o in held}
            reply["objects"] = [o for o in objects if id(o) not in held_ids]
            reply["max_commit_seq"] = max(min(seqs) - 1, int(db.get_meta("last_known_commit_seq") or 0))
            return reply
        keys = lambda: (db.get_meta("kek_dek_id"), db.get_meta("argon2_salt"))  # noqa: E731
        labels = lambda: {r["id"]: r["scope"] for r in db.fetchall("SELECT id, scope FROM deks")}  # noqa: E731
        keys_before, labels_before = keys(), labels()
        undo = _tamper_once(dev.client, "GET", "/api/sync", withhold)
        try:
            result = dev.client.pull()
            outcome = f"refused: {result['rollback_warning']}" if result.get("rollback_warning") \
                else "accepted"
        except KeyEpochStale:
            outcome = "asks for the account password"
        except REFUSALS as exc:
            outcome = f"refused: {exc}"
        except Exception as exc:
            self.log.append(f"server: withholds {kind} from {device}: crashed: {type(exc).__name__}: {exc}")
            raise AssertionError(f"{device}: the server withholding {kind} crashed it: {exc!r}\n"
                                 + self._trace()) from exc
        finally:
            undo()
        if not withheld:
            self.log.append(f"server: had no {kind} to withhold from {device}")
            # Nightly run on c78fd19: the pull still ran; unobserved, a later
            # edit of what it brought counted as losing that copy.
            self._observe(device)
            return
        self.log.append(f"server: withholds {len(withheld)} {kind} from {device} -> {outcome}")
        coverage_event(f"server withholds {kind}: {outcome.split(':')[0]}")
        assert keys() == keys_before, f"{device}: withheld {kind} changed its keys\n" + self._trace()
        after = labels()
        for dek_id, old in labels_before.items():
            new = after.get(dek_id, old)
            assert new == old or (old, new) in {("folder", "tier2"), ("folder", "root")}, (
                f"{device}: withheld {kind} relabelled DEK {dek_id} {old} -> {new}\n" + self._trace())
        self._observe(device)

    def server_refuses_one_write(self, data):
        """Review f474fc4 R18 (#512): one bad item does not hold up the whole
        sync. Two new entries go out in one push; the server refuses one of
        them (a per-object error, no version conflict) and takes the rest.
        The push must not raise, what the server took leaves the queue, the
        refused one stays queued, and the next settle (an honest server)
        sends it with no other way out.

        A step for scripted runs and saved programs, not a random rule: a
        new rule changes which rules the saved seeds (property_seeds.txt)
        draw, so they stop fitting or replay another path unnoticed."""
        device = self._device(data)
        folder = self._pick(data, self._folders(device), "folder")
        if folder is None:
            return
        dev = self.devices[device]
        before = _dirty_ids(dev.vault)
        for name in (self._token("E"), self._token("E")):
            self._local(device, f"create entry {name} in {folder}", lambda v, n=name: v.create_entry(
                folder, n, [{"key": "password", "value": n, "sensitive": True}]
            ))
        new = sorted(_dirty_ids(dev.vault) - before)
        if len(new) < 2:
            return
        target = new[0]
        seen: dict = {}

        def refusing(real, method, path, *args, **kwargs):
            body = args[0] if args else None
            if seen or method != "POST" or path != "/api/sync" or not isinstance(body, dict) \
                    or body.get("atomic_batch") or target not in {o.get("id") for o in body.get("objects") or []}:
                return real(method, path, *args, **kwargs)
            body = {**body, "objects": [o for o in body["objects"] if o.get("id") != target]}
            resp = real(method, path, body, *args[1:], **kwargs)
            seen["accepted"] = {a.get("id") if isinstance(a, dict) else a for a in (resp or {}).get("accepted") or []}
            return {**(resp or {}), "conflicts": list((resp or {}).get("conflicts") or [])
                    + [{"id": target, "error": "refused by the server (injected)"}]}

        # The client the push's own command uses (A keeps one, B makes a new one).
        command = self._command
        wrapped: list = []

        def refusing_command(name):
            d = command(name)
            if name == device and d.client not in [c for c, _ in wrapped]:
                own = d.client._request
                wrapped.append((d.client, own))
                d.client._request = lambda m, p, *a, **kw: refusing(own, m, p, *a, **kw)
            return d
        self._command = refusing_command
        try:
            self._push(device)
        finally:
            del self._command
            for client, own in wrapped:
                client._request = own
        if not seen:
            self.log.append(f"server: {device}'s push did not send {target}; nothing refused")
            return
        self.log.append(f"server: refused {target} from {device}'s push, took {len(seen['accepted'])}")
        assert outbox.has(dev.vault.db, outbox.WRITE, target), (
            f"{device}: the write the server refused left the queue\n" + self._trace())
        stuck = (seen["accepted"] & set(new)) & _dirty_ids(dev.vault)
        assert not stuck, f"{device}: {sorted(stuck)} went out but stay queued\n" + self._trace()
        if seen["accepted"] & set(new):
            coverage_event("one write refused, the rest of the push went out")

    @precondition(lambda self: not self.made_up)
    @rule(data=st.data())
    def server_makes_up_a_member(self, data):
        """Review 7c10379 H2: the server activates an account 'Eve' no admin
        approved and stores an envelope she signed to herself on a folder's
        key. Eve is no member of anything: no client may give her a key
        (no_key_for_made_up_accounts), above all not a re-key of that folder
        after a revocation."""
        device = self._device(data)
        dev = self.devices[device]
        # The server takes an envelope only on a key it knows a folder of.
        on_server = {o["id"] for o in self.db._storage["vault_objects"]
                     if o["object_type"] == "dek" and o.get("parent_ref")}
        # Review a159e97 H1: her envelope on the new key of a re-key that waits
        # (its push landed, the device did not learn it), which 'sezam
        # abandon-rekey' grants again on the key the folder goes back to.
        batch = rekey_batch(dev.vault.db)
        pending = sorted(d for d in (batch.get("dek_map") or {}).values() if d in on_server)
        if pending and data.draw(st.booleans(), label="on the pending re-key's key"):
            dek_id, folder = data.draw(st.sampled_from(pending), label="pending dek"), "pending re-key"
            coverage_event("made-up member on a pending re-key's key")
        else:
            folder = self._pick(data, self._folders(device), "folder")
            if folder is None:
                return
            dek_id = dev.vault.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
            if dek_id not in on_server:
                return
        name = self._token("eve")
        # The server could mint the invitation itself; the admin's is the shortcut.
        try:
            invitation = self._call(device, "create_invitation")
        except (RuntimeError, ServerError) as error:
            # S6.1: with the log lost no admin invites (team_log_required),
            # and after a member's forged restore of it the founder is no
            # admin by it; the lying server mints the invitation on its own.
            # R19 (manual stateful-phone 46984167524 on 6b17502): an admin
            # device that pins the lost log without a copy of it invites
            # nobody either; it waits for a device holding the log (INV-8).
            # R12 seed 120504 (TL-h on fd932f1): a device behind a sibling's
            # identity rotation the log names invites nobody until it takes it.
            # R13 deep d12-tl1: nor does one that saw the server go back and
            # holds no log yet (founding it pulls first), until its full resync.
            if ("no team log" not in str(error) and "Admin required" not in str(error)
                    and not self._waits_for_lost_log(device, error)
                    and not self._waits_for_sibling_rotation(device, error)
                    and not self._waits_for_full_resync(device, error)):
                raise
            token = os.urandom(16).hex()
            now_ms = int(time.time() * 1000)
            self.db._storage["invitation_tokens"].append({
                "token_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
                "created_by": self.devices[device].vault.db.get_meta("user_id"),
                "created_at": now_ms, "expires_at": now_ms + 3600_000, "is_used": 0,
            })
            invitation = {"invitation_token": token}
            self.log.append(f"server: mints an invitation itself ({device} may not: {error})")
        vault = Vault.create(self.tmp / f"made_up_{name}", PASSWORD, PARAMS)
        vault.db.set_meta("username", name)
        poll = cli._poll_for_approval
        cli._poll_for_approval = lambda *a, **k: None
        try:
            cli._server_register_and_upload(
                self.url, vault, PASSWORD, is_bootstrap=False,
                invitation_token=invitation["invitation_token"], genesis_hash=invitation.get("genesis_hash"),
            )
        finally:
            cli._poll_for_approval = poll
        eve = vault.db.get_meta("user_id")
        user = next(u for u in self.db._storage["users"] if u["id"] == eve)
        user["status"] = "active"  # nobody approved her
        client = SyncClient(vault.db, self.url, vault.keypair, eve)
        client.authenticate()
        envelope = client._make_sync_object(
            id=new_ulid(), object_type="envelope", payload=os.urandom(88),
            parent_ref=dek_id, target_user_id=eve, access_level="read",
        )
        # Capability run 196: signing the envelope makes her an 'admin' to a
        # pull. She writes a folder directly below the account's root and one
        # in it; for 'unknown parent' the server then keeps the first back for
        # good (H2). No device may show either.
        where = data.draw(st.sampled_from([None, "root", "unknown parent"]), label="eve_writes")
        objects = [envelope]
        if where is not None:
            meta = bytes([1, 1, 2]) + dek_id.encode("ascii") + b"\x00" * 24 + os.urandom(48)
            top, sub = new_ulid(), new_ulid()
            for obj_id, parent in ((top, dev.vault.db.get_meta("root_node_id")), (sub, top)):
                objects.append(client._make_sync_object(
                    id=obj_id, object_type="node", payload=meta, parent_ref=parent,
                ))
        from server.app import team_log as server_team_log

        user["is_admin"] = 1  # the server takes from her what it takes from an admin
        # With a team log the server's own rules refuse her envelope (only an
        # admin the log names seals a team key) and her folders; a lying
        # server skips them.
        # The folder rule is the core's push rule (U5g): (decided, refusal).
        lies = {"envelope_refusal": None, "write_refusal": (False, None)}
        rules = {name: getattr(server_team_log, name) for name in lies}
        for name, lie in lies.items():
            setattr(server_team_log, name, lambda *_a, _lie=lie, **_k: _lie)
        try:
            with users_row_deciding():  # and takes the users row, not the log, as the admin (INV-1)
                reply = client._request("POST", "/api/sync", {
                    "objects": objects, "atomic_batch": False,
                    "key_epoch": int(vault.db.get_meta("key_epoch") or 0),
                }, auth=True)
        finally:
            for name, rule_fn in rules.items():
                setattr(server_team_log, name, rule_fn)
            user["is_admin"] = 0
            vault.lock()
        assert reply.get("accepted"), f"the made-up envelope did not land: {reply}"
        self.made_up[eve] = dek_id
        self.log.append(f"server: made up account {name} ({eve}) with her own envelope on {dek_id} ({folder})")
        coverage_event("server makes up a member")
        if where is not None:
            landed = {a["id"] for a in reply.get("accepted") or []}
            assert {top, sub} <= landed, f"her folders did not land: {reply}"
            if where == "unknown parent":
                rows = self.db._storage["vault_objects"]
                rows[:] = [row for row in rows if row["id"] != top]
                self.forged_by_made_up.add(sub)
            else:
                self.forged_by_made_up |= {top, sub}
            self.log.append(f"server: {name} writes folders {top} (below the root) and {sub} in it;"
                            f" {where}")
            coverage_event(f"made-up member writes below {where}")

    @invariant()
    def no_folder_a_made_up_account_wrote(self):
        for device, dev in self.devices.items():
            leaked = self.forged_by_made_up & {
                row["id"] for row in dev.vault.db.fetchall("SELECT id FROM nodes")
            }
            assert not leaked, (f"{device} shows {sorted(leaked)}, written by an account the server"
                                " made up\n" + self._trace())

    @rule(data=st.data(), access=st.sampled_from(["read", "write"]))
    def server_swaps_a_member_key(self, data, access):
        """Review 7c10379: /api/users is the server's word too. During a grant
        it answers for the member with a keypair of its own. The admin
        compares the fingerprint with the member out of band, so it is
        confirmed only when it is the member's: the grant may be refused,
        but no envelope may be sealed to the server's key."""
        device = self._device(data)
        member = self._pick(data, self._active_members(), "member")
        folder = self._pick(data, self._folders(device), "folder")
        if member is None or folder is None:
            return
        dev, real = self.devices[device], self.members[member].vault.keypair
        fake = generate_keypair()
        real_fp = hashlib.sha256(bytes(real.signing_pk) + bytes(real.encryption_pk)).hexdigest()
        before = {o["id"] for o in self.db._storage["vault_objects"] if o["object_type"] == "envelope"}
        dirty = _dirty_ids(dev.vault)
        dev.client._signing_key_rings.pop(member, None)
        dev.client._tofu_checked_user_ids.discard(member)
        undo = _tamper_once(dev.client, "GET", f"/api/users/{member}/keys", lambda reply: {
            **reply, "signing_pk": bytes(fake.signing_pk).hex(), "encryption_pk": bytes(fake.encryption_pk).hex(),
        }, every=True)
        try:
            revocation.grant_member(
                dev.vault, dev.client, member, folder, access, confirm_fingerprint=lambda fp: fp == real_fp
            )
            outcome = "granted"
        except (ValueError, RuntimeError, TofuKeyChangeError) as exc:
            outcome = f"refused: {type(exc).__name__}: {exc}"
        finally:
            undo()
        self.log.append(f"server: swaps {self.members[member].name}'s key in {device}'s grant of {folder} -> {outcome}")
        coverage_event(f"server swaps a member key: {outcome.split(':')[0]}")
        if outcome == "granted" or _GRANT_DEFERRED in outcome:
            self._note_granted(member, folder, access)
        self._note_pushed(device, dirty)
        self.track_member_keys()  # the admin keys an envelope may be sealed with
        for obj in self.db._storage["vault_objects"]:
            if obj["object_type"] != "envelope" or obj["id"] in before or obj.get("is_deleted"):
                continue
            if obj.get("target_user_id") != member:
                continue
            opened = False
            for pk in self.admin_pks:
                with contextlib.suppress(Exception):
                    open_envelope(bytes(obj["payload"]), self.members[member].encryption_sk, pk)
                    opened = True
                    break
            assert opened, (f"{device} sealed {obj.get('parent_ref')} to the key the server swapped in"
                            f" for {self.members[member].name}\n" + self._trace())

    @rule(data=st.data(), lie=st.sampled_from(["revoked_active", "member_admin"]))
    def server_lies_about_users(self, data, lie):
        """Review a159e97: /api/users is the server's word. Through one push
        and pull of a device it calls every revoked member active, or every
        member an admin. A revoked member gets no key for it (settle checks
        their envelopes) and nobody's access level grows (no_write_level_nobody_granted)."""
        device = self._device(data)
        if not self.members:
            return

        def mutate(user: dict) -> dict:
            if user.get("id") not in self.members:
                return user
            if lie == "revoked_active" and user.get("status") == "revoked":
                coverage_event("server calls a revoked member active")
                return {**user, "status": "active"}
            if lie == "member_admin":
                coverage_event("server calls a member an admin")
                return {**user, "is_admin": True}
            return user
        real = SyncClient.list_users
        SyncClient.list_users = lambda client: [mutate(dict(u)) for u in real(client)]
        try:
            self.log.append(f"server: lies about users ({lie}) to {device}")
            self._push(device)
            self._pull(device)
        finally:
            SyncClient.list_users = real

    @rule(data=st.data(), key=st.sampled_from(field_lies.GENERIC), how=st.integers(0, 2))
    def server_lies_in_a_field(self, data, key, how):
        """Review e443cbc #428 (INV-3): the server lies in one field the
        register (server/app/unsigned_fields.py) calls a hint, through a login,
        a push and a pull of one device. The device may refuse (withholding);
        it must not crash, and the invariants and the settle find nothing
        forged or lost."""
        device = self._device(data)
        dev = self._command(device)
        db = dev.vault.db
        lied: list[str] = []
        real = SyncClient._request

        def lie(method, path, reply):
            if reply is not None:
                reply = copy.deepcopy(reply)
                if field_lies.tamper(key, method, path, reply, how):
                    lied.append(f"{method} {path.split('?')[0]}")
            return reply

        def lying(client, method, path, *args, **kwargs):
            reply = real(client, method, path, *args, **kwargs)
            return lie(method, path, reply) if client._db is db else reply
        # The device's client recorded its own request at creation (_new_client).
        first = dev.client
        own = first._request
        first._request = lambda method, path, *a, **kw: lie(method, path, own(method, path, *a, **kw))
        before = _dirty_ids(dev.vault)
        dev.client.token = None  # a login too
        outcomes = []
        SyncClient._request = lying
        self.field_lie = key
        try:
            for step in ("push", "pull"):
                try:
                    result = self._call(device, step)
                    outcomes.append(f"{step} ok")
                    if isinstance(result, dict) and result.get("rollback_warning"):
                        # Plan WP0 (a): as after _push and _pull, a server seen
                        # going back is the full resync's to settle.
                        outcomes.append(f"{step} saw the server go back")
                        self.resync_due.add(device)
                except Exception as exc:
                    if self._lie_refused(exc):
                        outcomes.append(f"{step} refused: {exc}")
                        # Plan WP0 (a): a refusal that names the full resync on a
                        # device holding the rollback flag notes it as due.
                        self._waits_for_full_resync(device, exc)
                        continue
                    self.log.append(f"server: lies in {key} to {device}: {step} crashed: {exc!r}")
                    raise AssertionError(f"{device}: a lie in {key} crashed its {step}: {exc!r}\n"
                                         + self._trace()) from exc
        finally:
            self.field_lie = None
            SyncClient._request = real
            first._request = own
        coverage_event(f"server lies in {key}" if lied else "server lies in a field it did not send")
        self.log.append(f"server: lies in {key} ({how}) to {device} at {sorted(set(lied)) or 'nothing'}"
                        f" -> {'; '.join(outcomes)}")
        self._note_pushed(device, before)

    @invariant()
    def no_key_for_made_up_accounts(self):
        for obj in self.db._storage.get("vault_objects", []):
            target = obj.get("target_user_id")
            if obj["object_type"] == "envelope" and target in self.made_up and not obj.get("is_deleted"):
                assert obj.get("owner_id") == target, (
                    f"{obj.get('owner_id')} sealed key {obj.get('parent_ref')} to {target},"
                    " an account the server made up\n" + self._trace())

    @invariant()
    def no_write_level_nobody_granted(self):
        """Review a159e97 H3: a member only ever granted 'read' gets no
        envelope saying 'write' from an admin, whatever a pull said."""
        admins = set(self.admins)
        for obj in self.db._storage.get("vault_objects", []):
            target = obj.get("target_user_id")
            if (obj["object_type"] != "envelope" or obj.get("is_deleted") or target not in self.members
                    or target in admins or obj.get("owner_id") == target or self.write_granted[target]):
                continue
            assert obj.get("access_level") != "write", (
                f"{obj.get('owner_id')} sealed key {obj.get('parent_ref')} to "
                f"{self.members[target].name} as 'write'; it was granted 'read' only\n" + self._trace())

    @invariant()
    def track_member_keys(self):
        """Remember every DEK a member was ever given and every account key."""
        for obj in self.db._storage.get("vault_objects", []):
            if obj["object_type"] == "envelope" and obj.get("target_user_id") in self.members:
                self.member_deks[obj["target_user_id"]].add(obj.get("parent_ref"))
        for dev in self.devices.values():
            with contextlib.suppress(Exception):
                self.admin_pks.add(bytes(dev.vault.keypair.encryption_pk))
        # R16-Z: a member who held the admin role sealed keys too (to itself).
        self.member_pks = getattr(self, "member_pks", set())
        for member in self.members.values():
            with contextlib.suppress(Exception):
                self.member_pks.add(bytes(member.vault.keypair.encryption_pk))

    # ── the web client (one browser tab, the unmodified app.js) ──
    #
    # The page pushes every save at once and pulls after it; what it could
    # not send stays queued in IndexedDB. Its view holds live objects only.

    WEB_ERRORS = (
        "Sync conflict",  # the save is queued, the banner offers Use server
        "(injected)",
        "error.key_epoch_changed",  # another device changed the keys: sign in again
        "error.session_ended",  # the server revoked the session: sign in again
        "entry.cross_scope_move",  # the page refuses to move across keys
        "sync.edit_blocked",  # no new edit on an item in conflict: resolve it first
    )

    def _web_snap(self, view: dict) -> dict[str, tuple]:
        root = view.get("rootNodeId")
        out: dict[str, tuple] = {}
        # Another account's tree the page shows locked ('tree.other_personal').
        foreign = {n["id"] for n in view.get("nodes", []) if n["undecryptable"]
                   and n.get("owner_id") and n["owner_id"] != view.get("userId")}
        while more := {n["id"] for n in view.get("nodes", []) if n["parent_ref"] in foreign} - foreign:
            foreign |= more
        for item in view.get("nodes", []) + view.get("entries", []):
            # INV-7: while the page refuses the team log only personal trees
            # open (the machine has none); the settle's equal views prove the
            # refusal ends once a device puts the log back.
            if item["id"] == root or item["undecryptable"] and (
                item["id"] in foreign or item["parent_ref"] in foreign or view.get("teamLogRefused")
            ):
                continue
            assert not item["undecryptable"], (
                f"W: {item['id']} cannot be decrypted in the page\n" + self._trace()
            )
            parent = "ROOT" if item["parent_ref"] == root else item["parent_ref"]
            out[item["id"]] = (True, item["name"], parent)
        return out

    def _web_accepted_restore(self, result: dict) -> None:
        """SM71: the page asked whether the server was restored and the user
        said yes. What it still queues goes out; what it had sent after the
        backup is queued again (S4a, requeueWritesTheServerLost), and its loss
        is still tolerated here (a copy the page held without its commit_seq)."""
        if not any("rollback_confirm" in c for c in result.get("confirms") or []):
            return
        lost = self._only_the_page_had(set(result["view"]["dirty"]) | set(result["view"]["conflicts"]))
        aside = self._web_held_set_aside(result, lost - self.traced)
        self._check_web_takeover_download(result, lost - self.traced - set(aside))
        self.traced |= lost - set(aside)
        self.web_set_aside_held.update(aside)
        self.log.append(f"W: accepted the restored server (lost what only the page had: {sorted(lost - set(aside))})"
                        + (f"; set aside, not lost: {sorted(aside)}" if aside else ""))

    def _web_read_set_aside(self, passwords: list[str]) -> dict | None:
        """The page's set-aside change records, each opened with the first of
        ``passwords`` that opens it ({id: {password, objects}}); None while the
        page is signed out (it names its records by its user)."""
        data = self.web.do("read_set_aside", passwords=passwords).get("data") or {}
        return data["records"] if data.get("readable") else None

    def _web_held_set_aside(self, result: dict, lost: set[int]) -> dict[int, str]:
        """Oracle narrowed (INV-7, R13 d13-tle1 on 3fd372c): of the own live
        writes the page counts as lost when the user accepted the restored
        server, those its set-aside record holds (event -> the password that
        opens it). A password change elsewhere ended the session (the server
        refused the token, error.session_ended) before the queue went out; the
        sign-in with the new password then sets the queue aside, sealed under
        the old KEK (D2), so the takeover download cannot hold it and the
        named way out, restore_set_aside with the previous password, posts it.
        Read from the record itself, never from the view's flag: a write that
        is not in it is still wanted in the download; one that is, is followed
        until it is on the server or queued again (_check_web_set_aside_held).
        A write whose object the download holds is not exempted: it is
        exported, as before this narrowing (an older record of the same object
        must not take it out of traced)."""
        downloaded = {obj.get("id") for text in result.get("downloads") or []
                      for obj in json.loads(text).get("objects") or []}
        own = {e for e in lost if self.events[e].device == WEB and self.events[e].state[0]
               and self.events[e].obj not in downloaded}
        if not own or not result["view"].get("set_aside"):
            return {}
        records = self._web_read_set_aside(self._web_passwords()) or {}
        opened = {obj: record["password"] for record in records.values() if record["password"]
                  for obj in record["objects"]}
        aside = {e: opened[self.events[e].obj] for e in own if self.events[e].obj in opened}
        if aside:
            coverage_event("a write the page holds set aside under the old password is not lost")
        return aside

    def _web_passwords(self) -> list[str]:
        """Every password the machine knows, the tab's last sign-in first."""
        known = [self.web_password, *self.salt_password.values(), PASSWORD]
        return list(dict.fromkeys(p for p in known if p))

    def _check_web_set_aside_held(self) -> None:
        """Each write _web_held_set_aside found set aside is on the server or
        in the page's queue again (the normal checks follow it from there), or
        still in the set-aside record: never silently gone. Signed out, the
        page lists no record; it is checked at its next sign-in. Runs after
        every step (web_set_aside_writes_not_gone) and at the end of the
        settle. Once queued again (by object id) the write is the queue's: the
        normal checks own it from there, a user's "use the server" choice
        included, and _check_nothing_lost still wants it at the end, since an
        exempted write is never traced. A choice met between two checks (the
        settle's restore, then "use the server's version") discharges it only
        for the objects that choice was made for, and only when the page
        showed the held write there at the choice (_web_discarded_set_aside)."""
        if not self.web_set_aside_held or self.web is None:
            return
        for e in [e for e in self.web_set_aside_held if e in self.server_known.get(self.events[e].obj, ())]:
            del self.web_set_aside_held[e]
        if self.web_ended or not self.web_view.get("unlocked"):
            return
        queued = set(self.web_view.get("dirty") or []) | set(self.web_view.get("conflicts") or [])
        for e in [e for e in self.web_set_aside_held if self.events[e].obj in queued]:
            del self.web_set_aside_held[e]
        if not self.web_set_aside_held:
            return
        records = self._web_read_set_aside(sorted(set(self.web_set_aside_held.values())))
        if records is None:
            return
        held = {obj for record in records.values() if record["password"] for obj in record["objects"]}
        gone = sorted(e for e in self.web_set_aside_held if self.events[e].obj not in held)
        assert not gone, (
            f"W: {[self.events[e].obj for e in gone]} (events {gone}), held set aside when the restored server "
            "was accepted, is gone: not on the server, not queued in the page, not in its set-aside record\n"
            + self._trace())

    @invariant()
    def web_set_aside_writes_not_gone(self):
        self._check_web_set_aside_held()

    def _exported_by_full_resync(self, device: str) -> set[int]:
        """RC1 #528 rule (b): a full resync takes the server's state; what only
        this device had went to the export file, not to the server."""
        exported = self._only_the_page_had(set(), device, resynced=True)
        if exported:
            coverage_event("a full resync exports what only the device had")
            self.log.append(f"{device}: full resync exported {sorted(exported)}")
            if device != PHONE_DEVICE:  # the phone's file: _check_phone_export
                # What an earlier full resync exported is in that one's copy.
                self._check_saved_copy(device, exported - self.traced)
        self.traced |= exported
        self.knowledge[device] -= exported
        self.unsent -= exported
        return exported

    def _check_saved_copy(self, device: str, exported: set[int]) -> None:
        """R13 d13-sae1: what a desktop's full resync counts as exported, that
        device's own live write, is a row of the copy it saved
        (``*-unsent-before-full-resync.db``, the newest), not just counted."""
        vault = self.devices[device].vault if device in self.devices else next(
            m.vault for m in self.members.values() if m.name == device)
        copies = sorted(vault.db.path.parent.glob("*-unsent-before-full-resync.db"))
        own = {self.events[e].obj for e in exported
               if self.events[e].device == device and self.events[e].state[0]}
        if not own:
            return
        assert copies, f"{device}: the full resync saved no copy, yet exported {sorted(own)}\n" + self._trace()
        with contextlib.closing(sqlite3.connect(f"file:{copies[-1]}?mode=ro", uri=True)) as conn:
            rows = {r[0] for t in ("nodes", "entries") for r in conn.execute(f"SELECT id FROM {t}")}
        assert own <= rows, (
            f"{device}: the copy its full resync saved ({copies[-1].name}) lacks {sorted(own - rows)}, "
            "which only that device held\n" + self._trace())

    def _check_web_takeover_download(self, result: dict, lost: set[int]) -> None:
        """R13 d13-sae1: what the page counts as lost when the user accepted
        the restored server, its own live write, is in the file that step
        downloaded (saveWebServerTakeover), not just counted (as
        _check_phone_export). A write the page sent meanwhile (a retry)
        and the server holds is in the server state the page took: its view
        after the step shows it, so it is not in the file."""
        own = {e for e in lost if self.events[e].device == WEB and self.events[e].state[0]}
        after = self._web_snap(result["view"]) if own else {}
        own = {self.events[e].obj for e in own
               if e not in self._closure(self.events[e].obj, after.get(self.events[e].obj))}
        if not own:
            return
        written = set()
        for text in result.get("downloads") or []:
            written |= {obj.get("id") for obj in json.loads(text).get("objects") or []}
        assert own <= written, (
            f"W: the restored server was accepted without {sorted(own - written)} in the downloaded "
            "file, which only the page held\n" + self._trace())

    def _phone_exports(self) -> dict[Path, set[str]]:
        """The phone's unsent-changes export files and the objects each holds."""
        return {path: {obj["id"] for obj in json.loads(path.read_text(encoding="utf-8"))["objects"]}
                for path in (self.tmp / "phone").rglob("sezam_unsent_*.json")}

    def _check_phone_export(self, before: dict, exported: set[int]) -> None:
        """Stateful-phone run 48930588678 (f4b58dd): what only the phone had
        is in the file its full resync wrote, not just counted as exported.
        A copy it sent before the account's identity rotation (taken over
        here) was left out, and the reseeded server never had it."""
        written = set().union(*(objs for path, objs in self._phone_exports().items() if path not in before))
        own = {self.events[e].obj for e in exported
               if self.events[e].device == PHONE_DEVICE and self.events[e].state[0]}
        assert own <= written, (
            f"P: the full resync's export lacks {sorted(own - written)}, which only the phone held\n"
            + self._trace())

    def _only_the_page_had(self, unsent: set, device: str = WEB, resynced: bool = False) -> set[int]:
        """What the page (or ``device``) knew that neither the server nor a device holds.

        ``resynced``: ``device`` just took the server's state (full resync),
        so its copy is the server's, and so is every other holder's copy of
        what only ``device`` wrote. R12 reviewer seed 120504
        (SecondAdminMachine SA-a): A's unsent move away and back equalled the
        server copy (A's own and m7's) by state, not by history; counted as
        held, it was not exported, and B's later delete of that copy looked
        like a loss of A's first move (as _kept_server_copy, nightly run on
        c78fd19).

        R13 d13-sae1: a member desktop's copy counts only for what that
        member wrote. _check_nothing_lost checks a write on its writer's
        desktop for a member and on the admins' copy for everyone else, and
        a member's copy of another device's write never goes back to the
        admins (a rejoin sends what its account owns, a pull takes the
        server's state); after a reseed only m6, removed, still held C's
        entry, which then counted as kept, not exported to the saved copy.
        What a full resync or the page counts as exported this way is
        checked in the file (_check_saved_copy) and the download
        (_check_web_takeover_download)."""
        # Per object (SM89): a later write of the page that reached the
        # server carries this one in its history, not its content.
        held = [snapshot(dev.vault) for dev in self.devices.values()]
        members = {m.name: self._member_snap(m) for m in self.members.values() if m.vault is not None}
        holds = self._kept_server_copy if resynced else self._closure

        def kept(event_id: int) -> bool:
            event = self.events[event_id]
            obj = event.obj
            own = [members[event.device]] if event.device in members else []
            return event_id in self.server_known.get(obj, ()) or any(
                event_id in holds(obj, snap.get(obj)) for snap in held + own)

        return {e for e in self.knowledge[device]
                if self.events[e].kind != "genesis" and self.events[e].obj not in unsent and not kept(e)}

    def _web_do(self, action: str, label: str, **step) -> dict:
        step.setdefault("confirm", True)  # the user answers yes to the page's questions
        refused_before = (self.web_view or {}).get("teamLogCause")
        result = self.web.do(action, **step)
        self.web_view = result["view"]
        self._web_accepted_restore(result)
        fired = result.get("failure") and result["failure"]["fired"]
        self.log.append(f"W: {label}" + (f" [{step['fail']['mode']} {step['fail']['method']}]" if fired else "")
                        + (f" -> {result['error']}" if result["error"] else ""))
        assert not result["rejections"], (
            f"W: {label} left unhandled rejections {result['rejections']}\n" + self._trace()
        )
        error = result["error"]
        if error and "retired by an identity rotation" in error and self._rotation_the_log_waits_for():
            coverage_event("the web page waits for a desktop's rotation the log names")
            self.log.append(f"W: waits for {self._rotation_the_log_waits_for()}'s identity rotation")
        elif (error and error.startswith("TEAM LOG MISMATCH")
              and action in ("save_object", "delete_entry", "restore_set_aside")
              and refused_before and refused_before == self.web_view["teamLogCause"]):
            # INV-7 (full run on b20ece6): the page refuses the team log (the
            # server lost it and this browser holds no copy to put back), so a
            # write outside the personal tree (the machine has none) names the
            # refusal and its way out, and sends nothing; the settle proves the
            # refusal ends once a device puts the log back. Changes set aside
            # and restored on sign-in are such writes too (stateful-deep
            # 46608917972, property_seeds.txt:40): they stay queued.
            coverage_event("the page refuses a team write while it refuses the team log")
            assert not [i for call in result["calls"] for i in call.get("objects") or []], (
                f"W: {label} sent objects while the page refuses the team log\n" + self._trace())
        elif (error and "folder waits for a re-key" in error and (
                action in ("save_object", "delete_entry") and self._web_write_waits_for_a_rekey(step)
                or action == "restore_set_aside" and self._web_restored_writes_wait_for_a_rekey(error))):
            # R16-N26 (nightly 45806253109 on ec6213d): a member was removed and
            # the folder's re-key is still queued on the admin's desktop. The
            # page seals nothing more under the key the member held (the server's
            # push rule, core.item_refusal) and sends nothing; the write is the
            # user's to make again once the re-key is out.
            coverage_event("the page refuses a write into a folder that waits for a re-key")
            sent = [i for call in result["calls"] for i in call.get("objects") or []]
            if action == "restore_set_aside":
                # Default run on 7cb606e (the same on 321b276): the restore put
                # back two changes, one in a folder that waits and one outside
                # every team folder. The page held the first back and sent the
                # second, as it must; what it sends is in no folder that waits.
                sent = [i for i in sent if self._web_write_waits_for_a_rekey({"id": i})]
            assert not sent, (
                f"W: {label} sent objects into a folder that waits for a re-key\n" + self._trace())
        elif error in self.WEB_LOG_REQUIRED and self._web_refused_while_the_log_is_lost(result):
            # Plan WP0 (d), R13 deep tldk3: the server lost its team log and
            # refuses an admin object of an account that founded no log there
            # (409 team_log_required, server/app/routers/sync.py), so the page's
            # atomic batch is refused whole. A device holding the log puts it
            # back (INV-7); the page keeps what it posted queued, and the
            # settle proves its retry lands it.
            coverage_event("the server refuses a web write while it lost the team log")
            refused = {i for call in self._web_refusals(result) for i in call.get("objects") or []}
            dropped = sorted(refused - set(self.web_view["dirty"]))
            assert not dropped, (
                f"W: {label}: the page dropped {dropped}, which the server refused for the team log it lost\n"
                + self._trace())
        elif error and not any(ok in error for ok in self.WEB_ERRORS):
            self.web_refused_result = result  # _web_write: what the page kept queued is still W's write
            raise AssertionError(f"W: {label} failed: {error}\n" + self._trace())
        if not (self.web_view["token"] and self.web_view["unlocked"]):
            self.web_ended = True
        return result

    # Plan WP0 (d): the page's text for 409 team_log_required, of the whole
    # request (t('team.log_required'), its i18n key here) or of each object of
    # an atomic batch: plan WP8 (R4) names it as the write's pending state
    # (the raw "Atomic batch conflict" is no longer what the page says).
    WEB_LOG_REQUIRED = ("team.log_required", "sync.pending.waits_for_team_log")

    @staticmethod
    def _web_refusals(result: dict) -> list[dict]:
        return [c for c in result["calls"] if c["method"] == "POST" and c.get("path") == "/api/sync"
                and c.get("status") not in (200, 304)]

    def _web_refused_while_the_log_is_lost(self, result: dict) -> bool:
        """Every push of the step the server refused, it refused with
        team_log_required (the whole request, or each object of an atomic
        batch: tests/web_browser.py records the reply's codes), while the
        server holds no team log."""
        refusals = self._web_refusals(result)
        return bool(refusals) and hasattr(self, "_server_log") and not self._server_log() and all(
            call.get("code") == "team_log_required" or (
                call.get("code") == "atomic_batch_conflict" and call.get("refused")
                and all(r.get("code") == "team_log_required" for r in call["refused"]))
            for call in refusals)

    def _web_restored_writes_wait_for_a_rekey(self, error: str) -> bool:
        """Each change the restore put back and the page then held back (named
        '<id>: vault.team_log_refused ...') is still queued and sits in a team
        folder that waits for a re-key: the page keeps it for after the re-key."""
        refused = re.findall(r"([0-9A-HJKMNP-TV-Z]{26}): vault\.team_log_refused", error)
        return bool(refused) and all(
            obj in self.web_view["dirty"] and self._web_write_waits_for_a_rekey({"id": obj}) for obj in refused)

    def _web_write_waits_for_a_rekey(self, step: dict) -> bool:
        """The server's log has the team folder the page's write ``step``
        seals under (the object itself or a folder above it) waiting for a re-key."""
        state = teamlog.replay(self._server_log())
        if state is None:
            return False
        parents = {o: s[2] for o, s in self._web_snap(self.web_view).items()}
        here, seen = step.get("id") or step.get("parent"), set()
        if step.get("id") and step.get("parent"):
            parents[step["id"]] = step["parent"]
        while here and here != "ROOT" and here not in seen:
            seen.add(here)
            if here in state.folders and teamlog.is_stale(state, here):
                return True
            here = parents.get(here)
        return False

    def _web_pulled(self, result: dict, skip: str | None = None) -> None:
        """What the page shows after it pulled: learnt; what it does not hold
        unsent is what the server has."""
        if self.web_ended:
            return
        snap = {o: s for o, s in self._web_snap(result["view"]).items() if o != skip}
        self._learn(WEB, snap)
        unsent = set(result["view"]["dirty"]) | set(result["view"]["conflicts"])
        # Only a pull shows the server; a retry that only posted shows the
        # page's old view (SM75: of a server restored since).
        calls = [c for c in result["calls"] if c.get("path") == "/api/sync"]
        pulled = any(c["method"] == "GET" and c.get("status") in (200, 304) for c in calls)
        posted = {i for c in calls if c["method"] == "POST" and c.get("status") == 200
                  for i in c.get("objects") or []}
        for obj, state in snap.items():
            if obj not in unsent and (pulled or obj in posted):
                if obj in posted:
                    self._sent(WEB, obj)
                self.server_known[obj] = self._closure(obj, state, sent_only=True)

    def _web_login(self) -> None:
        password = self._account_password()
        # Review C10 / D2: after a password change elsewhere the sign-in asks
        # once for the previous password (the keys the page kept under it).
        previous = {"old_password": self.web_password} if self.web_password not in (None, password) else {}
        # Only a sign-in that is through gives the page a session: one that
        # failed loaded no queue, so a retry there is the next sign-in's.
        self.web_ended = True
        result = self.web.do("login", username="admin", password=password, confirm=True, **previous)
        self.web_view = result["view"]
        self._web_accepted_restore(result)
        self.log.append(f"W: sign in ({password})" + (f" -> {result['error']}" if result["error"] else ""))
        if self._web_sign_in_waits(result):
            return
        assert result["error"] is None and self.web_view["unlocked"], (
            f"W: cannot sign in with the account password {password!r}: {result['error']}\n" + self._trace()
        )
        assert not result["rejections"], f"W: sign in left {result['rejections']}\n" + self._trace()
        self.web_ended = False
        previous, self.web_password = self.web_password, password
        self._web_pulled(result)
        if self.web_view["set_aside"]:
            # Unsent changes of the session before a password change elsewhere:
            # the banner asks for the previous password.
            self._web_pulled(self._web_do(
                "restore_set_aside", f"restore set-aside changes ({previous})", password=previous, confirm=True,
            ))
        self._web_imports_what_the_lie_took()

    def _web_sign_in_waits(self, result: dict) -> bool:
        """Oracle narrowed (INV-7, R13 deep d26-tl): the page's sign-in is
        refused as "retired by an identity rotation" while an admin desktop
        holds the rotation the log waits for (_rotation_the_log_waits_for), as
        the account's desktops are (_waits_for_sibling_rotation). A, which had
        not learned B's rotation, reseeded the lost server on the old key, and
        the log B put back retires it until B's push. Judged at each sign-in:
        the same refusal without such a desktop is a lockout. The page has no
        session meanwhile, so the rules sign in again and the settle, which
        is quiet only with the page signed in, demands what it shows then.
        What the page held unsent stays in its browser and has to arrive."""
        sibling = self._rotation_the_log_waits_for()
        if "retired by an identity rotation" not in (result["error"] or "") or sibling is None:
            return False
        assert not self.web_view["unlocked"] and not self.web_view["token"], (
            f"W: a refused sign-in left a session: {result['error']}\n" + self._trace())
        coverage_event("the web sign-in waits for a desktop's rotation the log names")
        self.log.append(f"W: signs in once {sibling} sent its identity rotation (key retired by the log)")
        return True

    def _web_reload(self) -> None:
        """The user reloads the page (or opens a new tab) and signs in."""
        self.web_idb = self.web.close()
        self.web = WebTab(self.url, self.tmp / "web.log", self.web_idb)
        self.log.append("W: reload")
        self._web_login()

    def _web_folders(self) -> list[str]:
        return [o for o, s in self._web_snap(self.web_view).items()
                if any(n["id"] == o for n in self.web_view["nodes"])]

    def _web_entries(self) -> list[str]:
        shown = self._web_snap(self.web_view)
        return [e["id"] for e in self.web_view["entries"] if e["id"] in shown]

    def _web_write(self, obj: str | None, state: tuple, label: str, action: str, failure, **step) -> None:
        """A save or delete in the page: the write is W's (made with what W
        knew before), everything else the page pulled after it is learnt."""
        if self.web_ended:
            self._web_reload()
            if self.web_ended:
                return  # _web_sign_in_waits
        before = self._web_snap(self.web_view)
        fail = {"method": "POST", "path": "/api/sync", "mode": failure} if failure else None
        self.web_refused_result = None
        try:
            result = self._web_do(action, label, **step, **({"fail": fail} if fail else {}))
        except AssertionError:
            refused, self.web_refused_result = self.web_refused_result, None
            if refused is not None:
                # Plan WP0 (c), tldk3: the page kept the write it posted queued
                # and its retry may land it; it is W's write before the step's
                # failure goes on (else the settle calls it a phantom).
                self._web_note_queued_write(obj, state, before, refused)
            raise
        posted = [i for call in result["calls"] for i in call.get("objects") or []]
        obj = self._web_written(obj, before, result)
        if obj is not None and obj in posted and before.get(obj) != state:
            self._event(WEB, obj, state, "write")
            reply = (result.get("failure") or {}).get("reply") or {}
            landed = obj in {a["id"] for a in reply.get("accepted") or []}
            if landed or (not self.web_ended and obj not in result["view"]["dirty"]):
                self._sent(WEB, obj)
                self.server_known[obj] = self._closure(obj, state, sent_only=True)
        self._web_pulled(result, skip=obj)

    def _web_written(self, obj: str | None, before: dict, result: dict) -> str | None:
        """``obj``, or for a new object the one the page sent (a new folder's
        key goes first, RC1 #530)."""
        if obj is not None:
            return obj
        posted = [i for call in result["calls"] for i in call.get("objects") or []]
        known = set(before) | {i for call in result["calls"] for i in call.get("keys") or []}
        return next((i for i in posted if i not in known and i not in self.events_objs()), None)

    def _web_note_queued_write(self, obj: str | None, state: tuple, before: dict, result: dict) -> None:
        """A write the server refused that the page posted in this step and
        still holds queued is W's (made with what W knew before)."""
        obj = self._web_written(obj, before, result)
        posted = {i for call in result["calls"] for i in call.get("objects") or []}
        if obj is not None and obj in posted and obj in result["view"]["dirty"] and before.get(obj) != state:
            coverage_event("a refused web write the page keeps queued is W's")
            self._event(WEB, obj, state, "write")

    def events_objs(self) -> set[str]:
        return {event.obj for event in self.events.values()}

    @precondition(lambda self: NODE and self.web is None)
    @rule()
    def open_web_tab(self):
        self.knowledge[WEB] = set()
        self.web = WebTab(self.url, self.tmp / "web.log", self.web_idb)
        self.log.append("W: open the web client")
        self._web_login()

    @precondition(lambda self: self.web is not None)
    @rule()
    def web_reload(self):
        self._web_reload()

    @precondition(lambda self: self.web is not None and not self.web_ended and not any(
        self.web_view.get(k) for k in ("dirty", "conflicts", "set_aside")))
    @rule()
    def web_new_browser(self):
        """The user signs in from another browser: an empty IndexedDB, so none
        of the old page's own records (capability review run 134). Only with
        nothing unsent, which would stay in the old profile (and with the
        session alive: an ended one's view does not list its queue).

        R16-N18 (default run on b70d6d3): a write the page sent after the
        last backup, taken by a restore before the page pulled again, is
        held by the old profile only (it queues it again, S4a, if the user
        goes back there). Left for good, it is lost as on a restore the
        user accepted (_web_accepted_restore)."""
        lost = {e for e in self._only_the_page_had(set()) if e <= getattr(self, "last_event_before_restore", 0)}
        if lost:
            coverage_event("a write only the abandoned browser held")
            self.traced |= lost
            self.log.append(f"W: the old browser alone held {sorted(lost)} (the server was restored)")
        self.web.close()
        self.web_idb = None
        self.knowledge[WEB] = set()
        self.web = WebTab(self.url, self.tmp / "web.log")
        self.log.append("W: sign in from another browser")
        self._web_login()

    WEB_FAILURES = st.sampled_from([None, None, "before", "after"])

    @precondition(lambda self: self.web is not None)
    @rule(data=st.data(), failure=WEB_FAILURES)
    def web_create_entry(self, data, failure):
        folder = self._pick(data, self._web_folders(), "folder")
        if folder is None:
            return
        name = self._token("E")
        self._web_write(None, (True, name, folder), f"create entry {name} in {folder}", "save_object", failure,
                        mode="entry", name=name, parent=folder,
                        fields=[{"key": "password", "value": name}])

    @precondition(lambda self: self.web is not None)
    @rule(data=st.data(), failure=WEB_FAILURES)
    def web_create_folder(self, data, failure):
        parent = self._pick(data, self._web_folders() + ["ROOT"], "parent")
        name = self._token("F")
        self._web_write(None, (True, name, parent), f"create folder {name} under {parent}", "save_object",
                        failure, mode="folder", name=name, parent=parent)

    @precondition(lambda self: self.web is not None)
    @rule(data=st.data(), failure=WEB_FAILURES)
    def web_edit_entry(self, data, failure):
        entry = self._pick(data, self._web_entries(), "entry")
        if entry is None:
            return
        parent = self._web_snap(self.web_view)[entry][2]
        name = self._token("E")
        self._web_write(entry, (True, name, parent), f"edit entry {entry} -> {name}", "save_object", failure,
                        mode="entry", id=entry, name=name, parent=parent,
                        fields=[{"key": "password", "value": name}])

    @precondition(lambda self: self.web is not None)
    @rule(data=st.data(), failure=WEB_FAILURES)
    def web_rename_folder(self, data, failure):
        folder = self._pick(data, self._web_folders(), "folder")
        if folder is None:
            return
        parent = self._web_snap(self.web_view)[folder][2]
        name = self._token("F")
        self._web_write(folder, (True, name, parent), f"rename folder {folder} -> {name}", "save_object",
                        failure, mode="folder", id=folder, name=name, parent=parent)

    @precondition(lambda self: self.web is not None)
    @rule(data=st.data(), failure=WEB_FAILURES)
    def web_move(self, data, failure):
        snap = self._web_snap(self.web_view)
        obj = self._pick(data, list(snap), "object")
        if obj is None:
            return
        is_entry = obj in self._web_entries()
        below = {obj} if is_entry else self._web_subtree(obj)
        targets = [f for f in self._web_folders() + ([] if is_entry else ["ROOT"])
                   if f not in below and f != snap[obj][2]]
        target = self._pick(data, targets, "target")
        if target is None:
            return
        _alive, name, _parent = snap[obj]
        step = {"mode": "entry" if is_entry else "folder", "id": obj, "name": name, "parent": target}
        if is_entry:
            password = next(e["password"] for e in self.web_view["entries"] if e["id"] == obj)
            step["fields"] = [{"key": "password", "value": password}]
        self._web_write(obj, (True, name, target), f"move {obj} -> {target}", "save_object", failure, **step)

    def _web_subtree(self, folder: str) -> set[str]:
        snap = self._web_snap(self.web_view)
        below = {folder}
        while True:
            more = {o for o, s in snap.items() if s[2] in below} - below
            if not more:
                return below
            below |= more

    @precondition(lambda self: self.web is not None)
    @rule(data=st.data(), failure=WEB_FAILURES)
    def web_delete_entry(self, data, failure):
        entry = self._pick(data, self._web_entries(), "entry")
        if entry is None:
            return
        _alive, name, parent = self._web_snap(self.web_view)[entry]
        self._web_write(entry, (False, name, parent), f"delete entry {entry}", "delete_entry", failure, id=entry)

    @precondition(lambda self: self.web is not None)
    @rule(failure=st.sampled_from([None, None, "after"]))
    def web_refresh(self, failure):
        if self.web_ended:
            self._web_reload()
            if self.web_ended:
                return  # _web_sign_in_waits
        fail = {"method": "GET", "path": "/api/sync", "mode": failure} if failure else None
        self._web_pulled(self._web_do("refresh", "refresh", confirm=True, **({"fail": fail} if fail else {})))

    def _web_use_server(self) -> None:
        conflicts = list(self.web_view["conflicts"])
        # The page's view at the choice, read only when a write is held set
        # aside (review 2, N3: no new decrypt check on other choices).
        shown = self._web_snap(self.web_view) if self.web_set_aside_held else {}
        known_before = set(self.knowledge[WEB])
        result = self._web_do("use_server", f"use the server's version of {conflicts}", confirm=True)
        after = self._web_snap(result["view"])
        for obj in conflicts:
            lost = {e for e in known_before if self.events[e].obj == obj}
            self.traced |= lost - self._kept_server_copy(obj, after.get(obj))
        self._web_discarded_set_aside(conflicts, shown)
        self._web_pulled(result)

    def _web_discarded_set_aside(self, conflicts: list[str], shown: dict[str, tuple]) -> None:
        """Oracle narrowed (INV-7, R13 sadk2): a write held set aside
        (_web_held_set_aside) whose object was in the page's conflict list
        when the user chose "use the server's version", and which the page
        showed for that object at the choice (``shown``, its view just
        before), was discarded by that choice, not lost. The restore queued it
        again and its push met a newer server copy (sadk2: the restored
        server's copy re-sealed by a re-key above the edit's base), and the
        user dropped the local version of that very object, as the page
        showed it; the settle only met it between two follow-up checks.
        Only the objects of that list, and only when the page showed the held
        write's own state there: a held write of any other object (a restore
        that dropped it while another object was in conflict), or one whose
        object is in conflict but shown without it (a restore that dropped it
        and put the server's copy in conflict as the local version), is still
        followed by _check_web_set_aside_held, and named gone."""
        decided = {e for e in self.web_set_aside_held if self.events[e].obj in conflicts
                   and tuple(self.events[e].state) == shown.get(self.events[e].obj)}
        for e in sorted(decided):
            del self.web_set_aside_held[e]
        self.traced |= decided
        if decided:
            coverage_event("a write held set aside is discarded by the user's choice for its object")
            self.log.append(f"W: the held set-aside write(s) {sorted(decided)} discarded by that choice")

    @precondition(lambda self: self.web is not None)
    @rule()
    def web_resolve_conflicts(self):
        if self.web_view.get("conflicts"):
            self._web_use_server()

    def _web_settle(self) -> None:
        if self.web_ended:
            self._web_reload()
            if self.web_ended:
                return  # _web_sign_in_waits; not quiet, so the next round signs in
        if self.web_set_aside_held and self.web_view["set_aside"] and not self.web_ended:
            # The way out the set-aside banner names: the password the record
            # opens with, then Restore (_check_web_set_aside_held); the newest
            # password first, as the page restores its records (a newer copy
            # in the queue wins over an older one).
            newest = list(dict.fromkeys(reversed([PASSWORD, *self.salt_password.values()])))
            for password in sorted(set(self.web_set_aside_held.values()), key=newest.index):
                self._web_pulled(self._web_do(
                    "restore_set_aside", f"restore set-aside changes ({password})", password=password, confirm=True))
        self._web_pulled(self._web_do("retry", "retry", confirm=True))
        if self.web_view["conflicts"] and not self.web_ended:
            self._web_use_server()

    def _web_quiet(self) -> bool:
        return self.web is None or not (
            self.web_ended or self.web_view["dirty"] or self.web_view["conflicts"]
        )

    @precondition(lambda self: self.web is not None)
    @rule(key=st.sampled_from(field_lies.CLIENT_GENERIC["web"]), how=st.integers(0, 2))
    def server_lies_to_the_web_in_a_field(self, key, how):
        """Review 10 section 7 point 4 (INV-3): the server lies in one field
        the register's web entries (CLIENT_FIELDS) call a hint, through the
        page's sign-in, retry and periodic pull. The page may refuse, ask or
        end the session (withholding); it must not throw, hang or leave an
        unhandled rejection, and after an honest sign-in the invariants and
        the settle find nothing forged or lost. What it showed meanwhile is
        not learnt (a hint may show something wrong)."""
        lied: list[str] = []
        outcomes = []
        self.web_idb = self.web.close()  # a reload: the sign-in is the page's first
        self.web = WebTab(self.url, self.tmp / "web.log", self.web_idb)
        self.server.liar.lie = (key, how, lied)
        password = self._account_password()
        try:
            for action, step in (("login", {"username": "admin", "password": password}),
                                 ("retry", {}), ("refresh", {})):
                result = self.web.do(action, confirm=True, **step)
                self._note_web_took_the_lie(action, result, password)
                error = result["error"] or ""
                outcomes.append(f"{action} {'-> ' + error[:80] if error else 'ok'}")
                if error.startswith("threw:") or "step never settled" in error or result["rejections"]:
                    self.log.append(f"server: lies in {key} ({how}) to W: {action} broke")
                    raise AssertionError(f"W: a lie in {key} broke its {action}: {error or result['rejections']}\n"
                                         + self._trace())
        finally:
            self.server.liar.lie = None
        if self.web_lie_files is not None:
            outcomes.append(f"the user took that server's state ({len(self.web_lie_files)} file(s) downloaded)")
        coverage_event(f"server lies to the web in {key}" if lied else "server lies to the web in a field it did not send")
        self.log.append(f"server: lies in {key} ({how}) to W at {sorted(set(lied)) or 'nothing'}"
                        f" -> {'; '.join(outcomes)}")
        self._web_reload()

    WEB_TAKEOVER_QUESTIONS = ("sync.rollback_confirm", "sync.older_checkpoint_confirm")

    def _note_web_took_the_lie(self, action: str, result: dict, password: str) -> None:
        """While the server lies the page may ask whether it was restored
        (head_commit_seq below what this browser saw, twice); the user says
        yes, with the password. The page then takes the server's state and
        downloads what it had not sent (docs/ZNAME_OBMEDZENIA.md, rule (b)).
        A file without that question is a queue dropped unasked."""
        asked = any(c.startswith(self.WEB_TAKEOVER_QUESTIONS) for c in result["confirms"])
        assert asked or not result["downloads"], (
            f"W: {action} saved the unsent changes to a file and dropped them, and asked nobody\n" + self._trace())
        if asked:
            self.web_lie_files = [*(self.web_lie_files or []), *((text, password) for text in result["downloads"])]

    def _web_imports_what_the_lie_took(self) -> None:
        """Oracle narrowed (INV-7, R13 i16): the user took the state of a
        server that lied it went back (_note_web_took_the_lie), and the page
        put what it had not sent into the file and out of its queue. The rule
        did not look at that answer, so the settle called the change "lost
        without a conflict".

        Nothing is excused for it: at the first sign-in after the lie each of
        the page's own live writes that is now on no device, not on the
        server, not queued and not set aside has to be in a file of that very
        answer, and the user imports the files (Settings, "Import unsent
        changes", the way out the question names). The change is then queued
        or in a conflict again, and the usual checks own it. Only a write its
        author deleted afterwards, unsent, stays out: the file lists the
        delete, and the import brings no delete back (it says so)."""
        files, self.web_lie_files = self.web_lie_files, None
        if files is None:
            return
        shown = self._web_snap(self.web_view)
        lost = {
            e for e in self._only_the_page_had(set(self.web_view["dirty"]) | set(self.web_view["conflicts"]))
            if e not in self.traced and self.events[e].device == WEB and self.events[e].state[0]
            and e not in self._closure(self.events[e].obj, shown.get(self.events[e].obj))
        }
        lost -= set(self._web_held_set_aside({"view": self.web_view}, lost))
        listed: dict[str, bool] = {}
        for text, _password in files:
            for obj in json.loads(text)["objects"]:
                listed[obj["id"]] = listed.get(obj["id"], False) or not obj.get("is_deleted")
        missing = sorted({self.events[e].obj for e in lost} - set(listed))
        assert not missing, (
            f"W: the state of a server that lied was taken without {missing} in the downloaded file, "
            "which only the page held\n" + self._trace())
        deleted = {e for e in lost if not listed[self.events[e].obj] and self._deleted_later(self.events[e])}
        self.traced |= deleted
        wanted = {self.events[e].obj for e in lost - deleted}
        if not wanted:
            return
        coverage_event("the page imports what it had not sent when the user took a lying server's state")
        for text, password in files:
            self._web_do("import_unsent", f"import the unsent changes {sorted(wanted)}", text=text,
                         takeover_password=password)
        still = sorted(wanted - set(self.web_view["dirty"]) - set(self.web_view["conflicts"]))
        assert not still, (
            f"W: the import of the downloaded file did not bring {still} back\n" + self._trace())

    # ── the phone (tests/phone_device.py: the unmodified app services) ──
    #
    # Review 10 section 6: the phone as a device of the machine. It writes
    # locally and sends with the app's Sync (push, pull, the conflict
    # dialog); its view holds live objects only. A refusal is the phone's to
    # make; a programming error ('threw:') fails the run.

    def _phone_snap(self, view: dict) -> dict[str, tuple]:
        return {item["id"]: (True, item["name"], item["parent"])
                for item in view.get("nodes", []) + view.get("entries", [])}

    def _phone_do(self, action: str, label: str, **step) -> dict:
        result = self.phone.do(action, **step)
        self.phone_view = result["view"]
        error = result["error"]
        self.log.append(f"P: {label}" + (f" -> {error.splitlines()[0][:160]}" if error else ""))
        self.phone_waits = action == "connect" and self._phone_sign_in_waits(result)
        if error and not self.phone_waits and not error.startswith(("refused:", "offline", "push:")):
            raise AssertionError(f"P: {label} failed: {error}\n" + self._trace())
        return result

    # What the phone's refusal has to say (teamLogSignInRefusal in
    # mobile/lib/services/team_log_client.dart): what is missing, who ends the
    # wait and how. Settings' forget is on no screen of a phone without a vault.
    PHONE_TOLD = ("timovy dennik", 'na svojom desktope spusti "sezam pull"', "Potom sa prihlas znova")

    def _phone_sign_in_waits(self, result: dict) -> bool:
        """Oracle narrowed (INV-7, R13 i17): the first sign-in of a phone is
        refused while the server really holds no team log (its storage, not a
        reply), the account keys name one, and a desktop of the account holds
        it, whose next pull puts it back. The phone then has no session and no
        open vault, and the user is told what to wait for. Judged at each
        sign-in: with the log on the server, or on no desktop, the same
        refusal is a lockout. The phone's rules sign in again; the settle,
        whose desktops pull first, demands the phone signed in with what the
        others show."""
        error = result["error"] or ""
        if "retired by an identity rotation" in error:
            return self._phone_sign_in_waits_for_a_rotation(result)
        holders = [name for name, dev in sorted(self.devices.items())
                   if dev.vault.db.fetchone("SELECT seq FROM team_log LIMIT 1")]
        if ("does not match the independently confirmed genesis" not in error
                or not hasattr(self, "_server_log") or self._server_log() or not holders):
            return False
        view = result["view"]
        assert not (view["unlocked"] or view["open"] or view["session"]), (
            f"P: a refused first sign-in left a session or an open vault: {error}\n" + self._trace())
        assert all(told in error for told in self.PHONE_TOLD) and "Zabudnúť" not in error, (
            f"P: the refused sign-in does not say what to wait for: {error}\n" + self._trace())
        coverage_event("the phone's first sign-in waits for the team log the server lost")
        self.log.append(f"P: signs in once {' or '.join(holders)} put the team log back")
        return True

    # As PHONE_TOLD, for the server's refusal of a retired key (_key_retired in
    # server/app/dependencies.py).
    PHONE_TOLD_ROTATION = (
        "Open Sezam on the device where the keys were changed and sync it ('sezam push')",
        "then try again here")

    def _phone_sign_in_waits_for_a_rotation(self, result: dict) -> bool:
        """Oracle narrowed (INV-7, R13 i19): as _web_sign_in_waits, for a
        phone's first sign-in. It is refused while the server signs the
        account in with a key its own log (its storage, not a reply) has
        retired, and a desktop of the account holds the rotation that log
        names (_rotation_the_log_waits_for), whose next push ends it. The
        phone then has no session and no open vault, and the user is told
        which device to sync. Judged at each sign-in: without the retired key
        on the server, or without that desktop, the same refusal is a lockout.
        The settle demands the phone signed in with what the others show."""
        sibling = self._rotation_the_log_waits_for()
        if sibling is None or not self._server_log_retired_the_account_key():
            return False
        error = result["error"]
        left = [k for k in ("unlocked", "open", "session") if result["view"][k]]
        assert not left, (
            f"P: a refused first sign-in left a session or an open vault ({left}): {error}\n" + self._trace())
        assert all(told in error for told in self.PHONE_TOLD_ROTATION), (
            f"P: the refused sign-in does not say what to wait for: {error}\n" + self._trace())
        coverage_event("the phone's first sign-in waits for a desktop's rotation the log names")
        self.log.append(f"P: signs in once {sibling} sent its identity rotation (key retired by the log)")
        return True

    def _server_log_retired_the_account_key(self) -> bool:
        """The server's stored log names another signing key for the account
        than the account row the server signs in with."""
        user_id = self.devices["A"].vault.db.get_meta("user_id")
        account = next((u for u in self.db._storage.get("users", []) if u.get("id") == user_id), None)
        state = teamlog.replay(self._server_log()) if hasattr(self, "_server_log") else None
        member = state.members.get(user_id) if state is not None else None
        return account is not None and member is not None and member.active and (
            member.signing_pk != bytes(account.get("signing_pk") or b"").hex())

    def _phone_sign_in(self) -> bool:
        """The app's lock screen: the account password, the server asked.
        False: the phone's first sign-in waits (_phone_sign_in_waits)."""
        password = self._account_password()
        if self.phone_view.get("unlocked"):
            self._phone_do("lock", "lock")
        first = not self.phone_signed_in_once
        # The lock screen asks for the previous password once when the
        # password changed on another device; the user knows it.
        previous = {} if first or self.phone_password in (None, password) else {"previous": self.phone_password}
        result = self._phone_do("connect" if first else "unlock", f"sign in ({password})",
                                username="admin", password=password, **previous)
        if self.phone_waits:
            return False
        assert result["error"] is None and self.phone_view["unlocked"] and self.phone_view["session"], (
            f"P: cannot sign in with the account password {password!r}: {result['error']}\n" + self._trace())
        self.phone_signed_in_once = True
        self.phone_password = password
        # Stateful-phone run 48930588678 (f4b58dd): only the first connect
        # pulls before it answers; an unlock starts a sync in the background
        # whose errors it drops (a pull that stopped at a reseeded server's
        # rollback). What the phone holds then is not the server's.
        self._phone_pulled(result, pulled=first)
        return True

    def _phone_ready(self) -> bool:
        return bool(self.phone_view.get("unlocked") and self.phone_view.get("session")) or self._phone_sign_in()

    def _phone_pulled(self, result: dict, pulled: bool, before_dirty: set = frozenset()) -> None:
        """What the phone shows: learnt. A send took what it held unsent
        before and not after; after a pull, what it holds sent is the
        server's."""
        snap = self._phone_snap(result["view"])
        self._learn(PHONE_DEVICE, snap)
        unsent = set(result["view"].get("dirty") or []) | set(result["view"].get("conflicts") or [])
        for obj in before_dirty - unsent:
            self._sent(PHONE_DEVICE, obj)
            state = snap.get(obj, self.phone_wrote.get(obj))
            if state is not None:
                self.server_known[obj] = self._closure(obj, state, sent_only=True)
        if pulled:
            for obj, state in snap.items():
                if obj not in unsent:
                    self.server_known[obj] = self._closure(obj, state, sent_only=True)

    def _phone_sync(self, keep: str = "server") -> None:
        if not self._phone_ready():
            return
        for obj in self.phone_view.get("not_served") or []:
            # R12-N1: as _delete_what_was_deleted_elsewhere on a desktop.
            held = self._phone_snap(self.phone_view)
            if obj in self.collected and obj in held:
                coverage_event("the phone deletes what a list from 0 left out and was deleted elsewhere")
                folder = obj in self._phone_folders()
                self._phone_write(obj, (False, *held[obj][1:]), f"delete {obj} (deleted elsewhere)",
                                  "delete_folder" if folder else "delete_entry", id=obj)
        before = set(self.phone_view.get("dirty") or [])
        known_before = set(self.knowledge[PHONE_DEVICE])
        result = self._phone_do("sync", f"sync (conflicts: {keep})", keep=keep)
        after = self._phone_snap(result["view"])
        if keep == "server":
            self._learn(PHONE_DEVICE, after)
        for obj in result.get("resolved") or []:
            # The conflict dialog, as _resolve on a desktop.
            if keep == "server":
                lost = {e for e in known_before if self.events[e].obj == obj}
                self.traced |= lost - self._kept_server_copy(obj, after.get(obj))
            else:
                server = self.server_known.get(obj, set())
                self.traced |= {e for e in server if self.events[e].obj == obj} - known_before
                self.knowledge[PHONE_DEVICE] |= server
                state = after.get(obj) or self.phone_wrote.get(obj)
                if state is not None:
                    self._event(PHONE_DEVICE, obj, state, "write")
        # A push error names the objects the server did not take (they stay
        # unsent); the rest went out and the pull ran.
        if result["error"] is None or result["error"].startswith("push:"):
            self._phone_pulled(result, pulled=True, before_dirty=before)
        else:
            self._learn(PHONE_DEVICE, after)
            if "FullResyncRequiredException" in result["error"]:
                # The app's dialog: export, full resync to the server's state.
                coverage_event("the phone asks for a full resync")
                files = self._phone_exports()
                resynced = self._phone_do("full_resync", "full resync")
                if resynced["error"] is None:
                    self._phone_pulled(resynced, pulled=True)
                    self._check_phone_export(files, self._exported_by_full_resync(PHONE_DEVICE))
                    return
            # Refused (keys changed elsewhere, the session ended): the user
            # signs in again, as the app's lock screen asks.
            self.phone_view["session"] = False

    def _phone_folders(self) -> list[str]:
        return [n["id"] for n in self.phone_view.get("nodes", [])]

    def _phone_entries(self) -> list[str]:
        return [e["id"] for e in self.phone_view.get("entries", [])]

    def _phone_write(self, obj: str | None, state: tuple, label: str, action: str, **step) -> None:
        """A write on the phone, made with what it knew; the Sync sends it."""
        if not self._phone_ready():
            return
        before = self._phone_snap(self.phone_view)
        result = self._phone_do(action, label, **step)
        if result["error"] is not None:
            return
        after = self._phone_snap(result["view"])
        if obj is None:  # a new object: the one the phone shows now
            obj = next((o for o in after if o not in before), None)
            assert obj is not None, f"P: {label} shows nothing new\n" + self._trace()
        if before.get(obj) != state:
            self._event(PHONE_DEVICE, obj, state, "write")
            self.phone_wrote[obj] = state
        self._learn(PHONE_DEVICE, {o: s for o, s in after.items() if o != obj})

    @precondition(lambda self: PHONE and self.phone is None)
    @rule()
    def open_phone(self):
        self.knowledge[PHONE_DEVICE] = set()
        self.phone = PhoneDevice(self.url, self.tmp / "phone")
        self.phone_view = self.phone.first["view"]
        self.log.append("P: open the phone app")
        self._phone_sign_in()

    @precondition(lambda self: self.phone is not None)
    @rule(data=st.data())
    def phone_create_entry(self, data):
        if not self._phone_ready():
            return
        folder = self._pick(data, self._phone_folders(), "folder")
        if folder is None:
            return
        name = self._token("E")
        self._phone_write(None, (True, name, folder), f"create entry {name} in {folder}", "create_entry",
                          parent=folder, name=name, value=name)

    @precondition(lambda self: self.phone is not None)
    @rule(data=st.data())
    def phone_create_folder(self, data):
        if not self._phone_ready():
            return
        parent = self._pick(data, self._phone_folders() + ["ROOT"], "parent")
        name = self._token("F")
        self._phone_write(None, (True, name, parent), f"create folder {name} under {parent}", "create_folder",
                          parent=parent, name=name)

    @precondition(lambda self: self.phone is not None)
    @rule(data=st.data())
    def phone_edit_entry(self, data):
        if not self._phone_ready():
            return
        entry = self._pick(data, self._phone_entries(), "entry")
        if entry is None:
            return
        name = self._token("E")
        parent = self._phone_snap(self.phone_view)[entry][2]
        self._phone_write(entry, (True, name, parent), f"edit entry {entry} -> {name}", "edit_entry",
                          id=entry, name=name, value=name)

    @precondition(lambda self: self.phone is not None)
    @rule(data=st.data())
    def phone_delete_entry(self, data):
        if not self._phone_ready():
            return
        entry = self._pick(data, self._phone_entries(), "entry")
        if entry is None:
            return
        _alive, name, parent = self._phone_snap(self.phone_view)[entry]
        self._phone_write(entry, (False, name, parent), f"delete entry {entry}", "delete_entry", id=entry)

    @precondition(lambda self: self.phone is not None)
    @rule(keep=st.sampled_from(["server", "mine"]))
    def phone_sync(self, keep):
        self._phone_sync(keep)

    @precondition(lambda self: self.phone is not None)
    @rule(key=st.sampled_from(field_lies.CLIENT_GENERIC["mobile"]), how=st.integers(0, 2))
    def server_lies_to_the_phone_in_a_field(self, key, how):
        """Review 10 section 7 point 4 (INV-3): the server lies in one hint of
        the register's mobile entries through the phone's sign-in and Sync.
        The phone may refuse or open offline; it must not throw, and after an
        honest sign-in the settle finds nothing forged or lost. What it showed
        meanwhile is not learnt."""
        if not self._phone_ready():
            return
        lied: list[str] = []
        if self.phone_view.get("unlocked"):
            self._phone_do("lock", "lock")
        self.server.liar.lie = (key, how, lied)
        outcomes = []
        try:
            for action, step in (("unlock" if self.phone_signed_in_once else "connect",
                                  {"username": "admin", "password": self._account_password()}),
                                 ("sync", {"keep": "server"})):
                result = self.phone.do(action, **step)
                self.phone_view = result["view"]
                error = result["error"] or ""
                outcomes.append(f"{action} {'-> ' + error.splitlines()[0][:80] if error else 'ok'}")
                if error.startswith("threw:"):
                    raise AssertionError(f"P: a lie in {key} broke its {action}: {error}\n" + self._trace())
        finally:
            self.server.liar.lie = None
        coverage_event(f"server lies to the phone in {key}" if lied else "server lies to the phone in a field it did not send")
        self.log.append(f"server: lies in {key} ({how}) to P at {sorted(set(lied)) or 'nothing'} -> {'; '.join(outcomes)}")
        self.phone_signed_in_once = True
        self._phone_sign_in()

    def _phone_quiet(self) -> bool:
        return self.phone is None or not (
            self.phone_waits or self.phone_view.get("dirty") or self.phone_view.get("conflicts"))

    # ── a malicious server: one lying reply, then honest again ──

    def _lie(self, data, lie: str, epoch: int, db=None):
        """The reply change for ``lie``, or None when it has nothing to work on."""
        if lie == "gc_floor":
            # R15 #428 (INV-3): gc_floor_seq is unsigned. An older, validly
            # signed version of something the device deleted comes again in a
            # reply that brings a new commit, the floor above the tombstone.
            tombs = {
                row["id"]: row["version"] for table in ("nodes", "entries")
                for row in db.fetchall(f"SELECT id, version FROM {table} WHERE is_deleted = 1")  # noqa: S608
            }
            obj_id = self._pick(data, sorted(
                i for i, version in tombs.items() if (self.wire.get(i) and min(self.wire[i]) < version)
            ), "revived")
            if obj_id is None:
                return None
            old = copy.deepcopy(self.wire[obj_id][min(self.wire[obj_id])])
            self.log.append(f"server: serves {old.get('object_type')} {obj_id} v{old['version']} again "
                            f"over its tombstone v{tombs[obj_id]}, GC floor above it")
            self.revived = (obj_id, "nodes" if old.get("object_type") == "node" else "entries", tombs[obj_id])

            def revive(reply):
                seq = reply.get("max_commit_seq")
                if reply.get("has_more") or not isinstance(seq, int) \
                        or seq <= int(db.get_meta("last_known_commit_seq") or 0):
                    return reply
                coverage_event("server revives a tombstone with a GC floor lie")
                reply.setdefault("objects", []).append({**old, "commit_seq": seq})
                reply["gc_floor_seq"] = seq
                return reply
            return revive
        if lie in ("replay", "replay_envelope"):
            kinds = {"envelope"} if lie == "replay_envelope" else {"node", "entry", "dek", "envelope"}
            obj_id = self._pick(data, [
                i for i, versions in self.wire.items()
                if len(versions) > 1 and versions[min(versions)].get("object_type") in kinds
            ], "replayed")
            if obj_id is None:
                return None
            old = copy.deepcopy(self.wire[obj_id][min(self.wire[obj_id])])
            self.log.append(f"server: replays {old.get('object_type')} {obj_id} v{old['version']}")

            def replay(reply):
                reply.setdefault("objects", []).append(old)
                return reply
            return replay
        if lie == "access_up":
            # Review a159e97 H3: an envelope's access_level is not signed.
            def escalate(reply):
                for obj in reply.get("objects") or []:
                    if obj.get("object_type") == "envelope" and obj.get("access_level") != "write":
                        coverage_event("server turns a pulled envelope into write")
                        obj["access_level"] = "write"
                return reply
            return escalate
        if lie in ("epoch_up", "weak_kdf"):
            return lambda reply: {**reply, "key_epoch": int(reply.get("key_epoch") or 0) + 1}
        if lie == "epoch_down":
            if epoch <= 0:
                return None
            return lambda reply: {**reply, "key_epoch": epoch - 1}
        if lie == "dek_order":
            # Run 155: a folder's key and its tier-2 key both name the folder;
            # the order they come in is unsigned.
            def reorder(reply):
                objects = reply.get("objects") or []
                at = [i for i, obj in enumerate(objects) if obj.get("object_type") == "dek"]
                for i, obj in zip(at, [objects[i] for i in reversed(at)]):
                    self.honest_scopes[obj["id"]] = obj.get("scope")
                    objects[i] = obj
                if len(at) > 1:
                    coverage_event("server reverses the pulled DEKs")
                return reply
            return reorder
        label = data.draw(st.sampled_from(["root", "audit", "personal", "tier2", "bogus"]), label="scope")

        def relabel(reply):
            for obj in reply.get("objects") or []:
                if obj.get("object_type") == "dek":
                    coverage_event("server relabels a pulled DEK")
                    self.honest_scopes[obj["id"]] = obj.get("scope")
                    obj["scope"] = label
            return reply
        return relabel

    @rule(data=st.data(), lie=st.sampled_from(LIES))
    def server_lies(self, data, lie):
        """Replayed signed objects, a key_epoch or DEK scope the server made
        up, cheap KDF params with a made-up password change: the client may
        refuse, must not crash, and must not change its keys for it; the
        invariants after the next settle show nothing was lost."""
        device = self._device(data)
        others = sorted(set(self.devices) - {device})
        made = None
        if lie in ("scope", "dek_order", "gc_floor") and others:
            # The reply carries a key this device does not hold yet: a folder
            # another device of the account just made (with a tier-2 entry,
            # so a second key names it).
            other = self._pick(data, others, "maker")
            name = self._token("F")
            entries = [self._token("E"), self._token("E")] if lie == "dek_order" else []

            def make(vault):
                folder = vault.create_node(name)
                for tier, entry in enumerate(entries, start=1):
                    vault.create_entry(folder, entry, [{"key": "password", "value": entry, "sensitive": True}],
                                       tier=tier)
                return folder
            holder = {}
            self._local(other, f"create folder {name} under ROOT"
                        + (f" with entries {entries} (tiers 1, 2)" if entries else ""),
                        lambda v: holder.setdefault("id", make(v)))
            # R13 deep 48956113530: a refused create (_local logs it) makes no folder.
            if "id" in holder:
                maker = self.devices[other].vault
                made = (holder["id"], maker.db.fetchone(
                    "SELECT dek_id FROM nodes WHERE id = ?", (holder["id"],))["dek_id"])
                self._push(other)
        dev = self._command(device)
        meta = dev.vault.db
        keys = lambda: (meta.get_meta("kek_dek_id"), meta.get_meta("argon2_salt"),  # noqa: E731
                        meta.get_meta("argon2_params"))
        before = keys()
        held_pk = bytes(dev.vault.keypair.encryption_pk)
        epoch = int(meta.get_meta("key_epoch") or 0)
        self.honest_scopes: dict[str, str | None] = {}
        self.revived = None
        mutate = self._lie(data, lie, epoch, meta)
        if mutate is None:
            return
        scopes = lambda: {row["id"]: (row["scope"], row["node_id"]) for row in meta.fetchall(  # noqa: E731
            "SELECT id, scope, node_id FROM deks")}
        scopes_before = scopes()
        undos = [_tamper_once(dev.client, "GET", "/api/sync", mutate)]
        if lie == "weak_kdf":
            # The made-up change elsewhere comes with a new salt and params a
            # GPU guesses through; deriving with them hands out the password.
            fake_salt = os.urandom(16).hex()
            undos.append(_tamper_once(dev.client, "GET", "/api/meta", lambda reply: {
                **reply, "argon2_salt": fake_salt,
                "argon2_params": {"time_cost": 1, "memory_cost": 8, "parallelism": 1},
            }, every=True))
        took_over = False
        try:
            try:
                result = dev.client.pull()
                # Run on d994f32: after a restore the pull stops at the
                # rollback before it reads the key epoch (nothing derived).
                outcome = f"refused: {result['rollback_warning']}" if result.get("rollback_warning") \
                    else "accepted"
            except KeyEpochStale:
                outcome = "asks for the account password"
                try:
                    password = self._account_password()
                    dev.client.adopt_rotated_key_material(dev.vault, password)
                    took_over = True
                    dev.password = password
                    outcome += ", took the keys over"
                except REFUSALS as exc:
                    outcome += f", take-over refused: {exc}"
            except REFUSALS as exc:
                outcome = f"refused: {exc}"
        except Exception as exc:
            self.log.append(f"{device}: lie {lie} crashed: {type(exc).__name__}: {exc}")
            raise AssertionError(f"{device}: a lying server ({lie}) crashed it: {exc!r}\n"
                                 + self._trace()) from exc
        finally:
            for undo in reversed(undos):
                undo()
        self.log.append(f"{device}: lie {lie} -> {outcome}")
        coverage_event(f"lie {lie}: {outcome.split(':')[0]}")
        if lie == "weak_kdf":
            # A pull refused for another reason (compacted past the
            # checkpoint) never asks for the password: nothing is derived.
            assert not took_over and ("below the minimum" in outcome or outcome.startswith("refused")), (
                f"{device}: derived the password with the server's cheap params: {outcome}\n" + self._trace()
            )
        if not took_over:
            assert keys() == before, f"{device}: the lie {lie} changed its keys\n" + self._trace()
        if self.revived is not None:
            # R16-N5 (gate 26 on 7429bfc): the same reply may bring a newer,
            # honest write over the tombstone - another device's edit that
            # built on the collected copy (sync_push COLLECTED_OBJECT). Only
            # a copy at or below the tombstone's version is the lie's.
            obj_id, table, tomb_version = self.revived
            row = meta.fetchone(f"SELECT is_deleted, version FROM {table} WHERE id = ?", (obj_id,))  # noqa: S608
            assert row is None or row["is_deleted"] or row["version"] > tomb_version, (
                f"{device}: an old version over a GC floor lie brought deleted {obj_id} back\n" + self._trace())
        # A DEK's role is never the server's word: a key held keeps its label
        # but for what the device derives itself (tier 2 from the entry
        # binding, root from the adopted root node), and a key it did not hold
        # gets the label the honest server sent (run 151: a folder key taken
        # as tier2 lost its folder to the next tier-2 key). Another user's key
        # (a second admin's root) is no role here whatever either server says.
        foreign = set(meta.get_meta_json("foreign_dek_ids") or [])
        for dek_id, (scope, node_id) in scopes().items():
            old = scopes_before.get(dek_id, (None,))[0]
            if old is None:
                honest = "folder" if dek_id in foreign else self.honest_scopes.get(dek_id, scope)
                assert scope == honest, (
                    f"{device}: the lie {lie} made folder {node_id}'s key {dek_id} a {scope} key"
                    f" (honest: {honest})\n" + self._trace())
            else:
                # Seed 828282 (#438 (7)): a folder's old key taken for tier 2
                # while its archive was withheld is retired once the archive
                # comes (_retire_keys_taken_for_tier2): the archive opening to
                # it is the device's own proof, whatever order the keys came in.
                retired = (old, scope, node_id) == ("tier2", "folder", None) and (
                    dev.vault.dek_mgr.successor_of(dek_id) is not None)
                assert scope == old or retired or (old, scope) in {("folder", "tier2"), ("folder", "root")}, (
                    f"{device}: the lie {lie} relabelled its DEK {dek_id} {old} -> {scope}\n"
                    + self._trace())
        if made is not None and outcome == "accepted" and not took_over:
            folder, folder_dek = made
            bound = meta.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))
            assert bound is None or bound["dek_id"] == folder_dek, (
                f"{device}: the lie {lie} bound folder {folder} to {bound['dek_id']}, not its key {folder_dek}\n"
                + self._trace())
        if took_over and bytes(dev.vault.keypair.encryption_pk) != held_pk:
            # R11-P0-6 (nightly 47257938954, SecondAdminMachine): the pull the
            # lie rode on stopped at the key epoch, before the envelopes sealed
            # again to the identity taken over. 'sezam pull' pulls again once it
            # took the keys over (as _take_over_account_keys does).
            coverage_event("a takeover inside a lying pull pulls the envelopes sealed again")
            self.takeover_unpulled.add(device)
            self._pull(device)
        self._observe(device)

    @rule(data=st.data(), trigger=st.sampled_from(["check_token", "gone"]), old_wraps=st.booleans())
    def server_lies_into_full_resync(self, data, trigger, old_wraps):
        """Review 7c10379 H1: the server makes a device full-resync (a head and
        commit token it made up, or 410 Gone) and answers the resync with the
        DEK wraps it kept from before a password change (the old KEK, a lower
        version, validly signed when current). The device may only refuse;
        every DEK its KEK opened still opens afterwards, at no lower version."""
        device = self._device(data)
        dev = self._command(device)
        db = dev.vault.db
        last_seq = int(db.get_meta("last_known_commit_seq") or 0)
        if last_seq == 0:
            return
        client = dev.client
        own = {
            row["id"]: row["version"] for row in db.fetchall("SELECT id, encrypted_dek, version FROM deks")
            if dev.vault.dek_mgr.can_unwrap(row["id"], bytes(row["encrypted_dek"]), row["version"])
        }
        went_back: dict[str, int] = {}
        if client.has_pending_key_change():
            # R16-N11 (manual CI 45767729679): a waiting key change re-wraps the
            # server's copy into itself at the server's version + 1. Two
            # unsent password changes had taken the DEK to v3 here, a version
            # no server or device ever saw; v2 over the acknowledged v1 is that
            # same change. Never below or at what the server acknowledged.
            acked = db.get_meta_json("pushed_dek_versions") or {}
            own = {dek_id: min(version, int(acked.get(dek_id) or 0) + 1) for dek_id, version in own.items()}
            went_back = self._own_wraps_the_restore_took(own, acked)
        replaced = []

        def old(reply):
            objects = reply.get("objects") or []
            for i, obj in enumerate(objects):
                versions = self.wire.get(obj.get("id")) or {}
                if obj.get("object_type") == "dek" and versions and min(versions) < obj.get("version", 0):
                    objects[i] = copy.deepcopy(versions[min(versions)])
                    replaced.append(f"{obj['id']} v{min(versions)}")
            return reply

        if trigger == "gone":
            # R11-P0-4 (review 11 of de4a8891): a 410 is no rollback; the pull
            # asks from 0 (no full resync), and that reply carries the lie.
            real = client._request
            sent = {"gone": False}

            def gone(m, path, *args, **kwargs):
                if m == "GET" and path.startswith("/api/sync"):
                    if not sent["gone"]:
                        sent["gone"] = True
                        raise ServerError(410, json.dumps({"detail": "compacted"}))
                    reply = real(m, path, *args, **kwargs)
                    return old(copy.deepcopy(reply)) if old_wraps and reply is not None else reply
                return real(m, path, *args, **kwargs)
            client._request = gone
            undo = lambda: setattr(client, "_request", real)  # noqa: E731
        else:
            # Every reply lies: one alone is fetched again (the core's gate).
            undo = _tamper_once(client, "GET", "/api/sync", lambda reply: {
                **reply, "head_commit_seq": last_seq - 1, "check_token": "made-up",
            }, every=True)
        try:
            try:
                result = client.pull()
            except REFUSALS as exc:
                result = {"refused": str(exc)}
        finally:
            undo()
        self.log.append(f"server: made-up {trigger} -> {device}: {result}")
        if trigger == "gone" and "refused" not in result and not result.get("rollback_warning"):
            # R12 (CI stateful-deep 47567058851 on d70aba5, property_seeds.txt
            # @70): the pull from 0 after the 410 is a pull. B learnt W's move
            # there and edited on it; C then kept its own over B's, and W's
            # move looked lost without a conflict.
            self._note_pulled(device, self._observe(device))
        wants = result.get("rollback_warning") or "full resync" in result.get("refused", "") \
            or "full-resync" in result.get("refused", "")
        if wants:
            self.resync_due.add(device)
            done = self._full_resync(device, old if old_wraps else None)
            # None: a blocker kept it from starting; False: it refused the answer.
            assert done is not False or replaced, (
                f"{device}: full resync refused though the server answered it honestly\n" + self._trace())
            if done is False:
                coverage_event("full resync refuses old DEK wraps under a pending key change")
            if done and went_back:
                self._wraps_follow_the_restored_server(device, result, own, went_back)
        elif trigger != "gone":
            return
        if replaced:
            self.log.append(f"server: answered {device}'s {'pull from 0' if trigger == 'gone' else 'full resync'}"
                            f" with old DEK wraps {replaced}")
            coverage_event("server answers a full resync with old DEK wraps")
        for dek_id, version in own.items():
            row = db.fetchone("SELECT encrypted_dek, version FROM deks WHERE id = ?", (dek_id,))
            if row is None:
                continue
            opens = dev.vault.dek_mgr.can_unwrap(dek_id, bytes(row["encrypted_dek"]), row["version"])
            assert row["version"] >= version and opens, (
                f"{device}: after a made-up {trigger} it took DEK {dek_id} v{row['version']} (was v{version})"
                f"{' at a lower version' if opens else ' that its KEK no longer opens'}\n" + self._trace())

    def _own_wraps_the_restore_took(self, own: dict[str, int], acked: dict) -> dict[str, int]:
        """The device's keys whose acknowledged wrap the server really no
        longer holds (its own storage, not what a lie serves): key -> the
        lower version it holds, from a restored backup."""
        served = {o["id"]: o["version"] for o in self.db._storage["vault_objects"] if o["id"] in own}
        return {dek_id: version for dek_id, version in served.items() if version < int(acked.get(dek_id) or 0)}

    def _wraps_follow_the_restored_server(self, device: str, told: dict, own: dict, went_back: dict) -> None:
        """Oracle narrowed (INV-4, R13 i14): a DEK wrap ends below the version
        this device had when all of this holds: the server was restored to a
        backup with an older wrap, the device's own key change waits (mostly
        the identity rotation the restore took, made again), and the user,
        told of the restore, confirmed the full resync. The change re-wraps
        the server's copy at the server's version + 1 (R16-N11 in the caller,
        with the version a restored server holds), never lower and always
        under its own KEK (the caller's assert). The version it leaves was
        never sent, or went with the restore. The settle walks the way out the
        user is told of (push) and checks it ended
        (_check_the_wraps_the_restore_took)."""
        notice = str(told.get("rollback_warning") or told.get("refused") or "")
        assert "restored from a backup" in notice and "sezam pull --full-resync" in notice, (
            f"{device}: its full resync goes back to the restored server's DEK versions untold: {notice}\n"
            + self._trace())
        for dek_id, version in went_back.items():
            own[dek_id] = min(own[dek_id], version + 1)
        self.wraps_restore_took.setdefault(device, set()).update(went_back)
        coverage_event("a waiting key change re-wraps the DEKs of a restored server")

    def _check_the_wraps_the_restore_took(self) -> None:
        """After the settle: the change that waited is on the server, and what
        the server holds is the wrap the device opens."""
        for device, keys in self.wraps_restore_took.items():
            if device not in self.devices:
                continue
            vault = self.devices[device].vault
            assert not self.devices[device].client.has_pending_key_change(), (
                f"{device}: its key change still waits after the settle\n" + self._trace())
            for obj in self.db._storage["vault_objects"]:
                assert obj["id"] not in keys or vault.dek_mgr.can_unwrap(
                    obj["id"], bytes(obj["payload"]), obj["version"]), (
                    f"{device}: the server's DEK {obj['id']} v{obj['version']} does not open after the settle\n"
                    + self._trace())
        self.wraps_restore_took.clear()

    def _retired_signers(self) -> list[tuple[str, SigningKey]]:
        """Leaked keys the server no longer serves as their account's current one."""
        def raw(value) -> bytes:
            return bytes.fromhex(value) if isinstance(value, str) else bytes(value or b"")
        current = {u.get("id"): raw(u.get("signing_pk")) for u in self.db._storage.get("users", [])}
        return [(uid, key) for uid, key in self.leaked_signers
                if uid in current and bytes(key.verify_key) != current[uid]]

    # Hypothesis picks a rule by its place in the rules sorted by name: a new
    # rule named to sort last keeps the saved counterexamples
    # (property_seeds.txt) fitting.
    @precondition(lambda self: self._retired_signers())
    @rule(data=st.data(), how=st.sampled_from(["new_device", "full_resync", "web"]))
    def with_a_leaked_retired_key_the_server_forges(self, data, how):
        """Goal #443 (review e443cbc R15, INV-3): the server holds a signing
        key an identity rotation retired. It serves the next version of a live
        object that key signed, signed with it, and stretches
        the archive's bound (retired_seq) over it. A device that never pinned a
        bound (a new device, a full resync, a web sign-in) may refuse or skip
        it, never take it: no voucher list names that version."""
        if how == "web" and not NODE:
            return
        retired = self._retired_signers()
        user_id, signer = retired[self._pick(data, range(len(retired)), "leaked key")]
        storage = self.db._storage
        signed = {o["id"]: o for o in storage["vault_objects"]
                  if o.get("object_type") == "entry" and not o.get("is_deleted")
                  and o.get("signature_user_id") == user_id}
        picked = self._pick(data, signed, "object")
        if picked is None:
            return
        target = signed[picked]
        original = copy.deepcopy(target)
        archives = [a for a in storage.get("user_key_archives", []) if a.get("user_id") == user_id]
        bounds = [a.get("retired_seq") for a in archives]
        # Well-formed content (the entry's own), so only the signature check
        # can refuse it.
        payload_hash = target["payload_hash"]
        version = target["version"] + 1
        counter = storage["commit_counter"][0]
        commit_seq = counter["next_seq"]
        counter["next_seq"] += 1
        canonical = SyncClient._build_signature_payload(
            id=target["id"], object_type="entry", parent_ref=target.get("parent_ref"),
            target_user_id=target.get("target_user_id"), is_deleted=0, version=version,
            payload_hash=payload_hash,
        )
        target.update(version=version, commit_seq=commit_seq,
                      client_signature=signer.sign(canonical).signature)
        for archive in archives:
            archive["retired_seq"] = 10**9
        obj = target["id"]
        self.log.append(f"server: signs {obj} v{version} with {user_id}'s retired key ({how})")
        try:
            if how == "new_device":
                name = self._token("fresh")
                try:
                    vault = self._new_vault(self.tmp / name)
                except REFUSALS as exc:
                    outcome, held = f"refused: {exc}", None
                else:
                    row = vault.db.fetchone("SELECT version FROM entries WHERE id = ?", (obj,))
                    outcome, held = "connected", row and row["version"]
                    vault.lock()
            elif how == "full_resync":
                device = self._device(data)
                client = self._command(device).client
                blocker = client.full_resync_blocker()
                if blocker:
                    self.log.append(f"{device}: full resync refused: {blocker}")
                    return
                row = self.devices[device].vault.db.fetchone("SELECT version FROM entries WHERE id = ?", (obj,))
                # Its own unsent change (a deleted folder's entry, say) can hold
                # that version number already: not the forgery.
                own = row and row["version"]
                try:
                    client.full_resync(confirmed=True)
                    outcome = "full resync done"
                    self._exported_by_full_resync(device)
                except REFUSALS as exc:
                    outcome = f"refused: {exc}"
                row = self.devices[device].vault.db.fetchone("SELECT version FROM entries WHERE id = ?", (obj,))
                held = row and row["version"] if (row and row["version"]) != own else None
            else:
                tab = WebTab(self.url, self.tmp / "web-leaked.log")
                try:
                    result = tab.do("login", username="admin", password=self._account_password(), confirm=True)
                finally:
                    tab.kill()
                outcome = f"refused: {result['error']}" if result["error"] else "signed in"
                # #517: the page holds back what a key the log retired signed
                # (heldForRetiredKey) and signs in with the rest.
                held_back = obj in result["view"].get("heldForRetiredKey", [])
                if held_back:
                    outcome = "signed in, held back"
                held = version if (result["error"] is None and not held_back) or (
                    result["error"] is not None and obj not in str(result["error"])) else None
        finally:
            # By id, not by the dicts above: a request that rolled back in
            # between put the memory database's deep copy from its start in
            # their place, the forgery with it (deep stateful run on c6d3dff).
            for row in storage["vault_objects"]:
                if row.get("id") == obj:
                    row.clear()
                    row.update(copy.deepcopy(original))
            restore = {a.get("id"): bound for a, bound in zip(archives, bounds)}
            for archive in storage.get("user_key_archives", []):
                if archive.get("id") in restore:
                    archive["retired_seq"] = restore[archive.get("id")]
        self.log.append(f"   -> {outcome}")
        coverage_event(f"leaked retired key ({how}): {outcome.split(':')[0]}")
        assert held != version, (
            f"{how}: took {obj} v{version}, signed by {user_id}'s retired key after its rotation\n"
            + self._trace())
        if how == "full_resync" and outcome == "full resync done":
            waits = self.devices[device].vault.db.get_meta_json(pending_store.RETIRED_KEY_HELD_META) or {}
            if obj in waits:
                # #513 capability run 792: the forgery waits, not taken; the
                # pending state's way out. R11-P1-5: it drops only what is
                # held; the device's unsent work stays queued.
                coverage_event("leaked retired key (full_resync): held, then the way out")
                vault_db = self.devices[device].vault.db
                def outbox_rows():
                    return [tuple(r) for r in vault_db.fetchall(
                        "SELECT kind, object_id FROM outbox ORDER BY kind, object_id")]

                queued = outbox_rows()
                self._command(device).client.drop_retired_key_holds()
                waits = vault_db.get_meta_json(pending_store.RETIRED_KEY_HELD_META) or {}
                self.log.append(f"{device}: pull --drop-held, the way out -> {len(waits)} still held")
                assert obj not in waits, self._trace()
                assert not waits and outbox_rows() == queued, self._trace()
            self._observe(device)

    @precondition(lambda self: self._retired_signers())
    @rule(data=st.data(), change=st.sampled_from(["deleted", "parent"]),
          how=st.sampled_from(["pull", "full_resync"]))
    def zero_trust_in_a_held_version_a_leaked_key_signs_again(self, data, change, how):
        """R17-N1 (review c02cc47, INV-2/INV-3): the server holds a signing key
        an identity rotation retired and signs a version that key signed (a
        voucher list names it, a device holds it) again, at the same version
        with other signed fields: as deleted, or below another folder. A voucher
        named (id, version, payload_hash) and against_held compared the payload
        alone, so every client took it as the copy it held. The device may
        refuse it (an equivocation), never take it."""
        retired = self._retired_signers()
        user_id, signer = retired[self._pick(data, range(len(retired)), "leaked key")]
        storage = self.db._storage
        signed = {o["id"]: o for o in storage["vault_objects"]
                  if o.get("object_type") == "entry" and not o.get("is_deleted")
                  and o.get("signature_user_id") == user_id}
        picked = self._pick(data, signed, "object")
        if picked is None:
            return
        target = signed[picked]
        changed = {"is_deleted": 1}
        if change == "parent":
            folders = sorted(o["id"] for o in storage["vault_objects"]
                             if o.get("object_type") == "node" and not o.get("is_deleted")
                             and o["id"] != target.get("parent_ref"))
            folder = self._pick(data, folders, "folder")
            if folder is None:
                return
            changed = {"parent_ref": folder}
        device = self._device(data)
        vault = self.devices[device].vault
        held_row = lambda: vault.db.fetchone(  # noqa: E731
            f"SELECT version, node_id, is_deleted, {outbox.queued('entries')} AS queued FROM entries WHERE id = ?",
            (picked,))
        before = held_row()
        if before is not None and before["queued"]:
            return  # its own change meets the copy in decide_pulled
        original = copy.deepcopy(target)
        counter = storage["commit_counter"][0]
        commit_seq = counter["next_seq"]
        counter["next_seq"] += 1
        forged = {**target, **changed}
        canonical = SyncClient._build_signature_payload(
            id=picked, object_type="entry", parent_ref=forged.get("parent_ref"),
            target_user_id=forged.get("target_user_id"), is_deleted=forged["is_deleted"],
            version=forged["version"], payload_hash=forged["payload_hash"],
        )
        target.update(changed, commit_seq=commit_seq, client_signature=signer.sign(canonical).signature)
        self.log.append(f"server: signs {picked} v{target['version']} again with {user_id}'s retired key, "
                        f"{changed} ({device} {how})")
        client = self._command(device).client
        try:
            if how == "full_resync" and client.full_resync_blocker():
                outcome = f"full resync refused: {client.full_resync_blocker()}"
            else:
                try:
                    result = client.full_resync(confirmed=True) if how == "full_resync" else client.pull()
                    outcome = "accepted" + (" (equivocation)" if (result or {}).get("equivocations") else "")
                    if how == "full_resync":
                        # R11-P1-5 (TeamLogMachine 20261204): rule (b), as the
                        # full_resync rule; what only this device had went to
                        # the saved copy, not lost without a conflict.
                        self._exported_by_full_resync(device)
                except REFUSALS as exc:
                    outcome = f"refused: {exc}"
        finally:
            # By id: a request that rolled back put the memory database's copy
            # from its start in their place (as the rule above).
            for row in storage["vault_objects"]:
                if row.get("id") == picked:
                    row.clear()
                    row.update(copy.deepcopy(original))
        self.log.append(f"   -> {outcome}")
        coverage_event(f"held version signed again ({change}, {how}): {outcome.split(':')[0]}")
        after = held_row()
        took = after is not None and after["version"] == forged["version"] and (
            after["node_id"] == forged["parent_ref"] if change == "parent" else after["is_deleted"] == 1)
        assert not took, (
            f"{device} took {picked} v{forged['version']} {changed}, signed again by {user_id}'s retired key\n"
            + self._trace())
        # R12-N7c (seed 7070707): the pull brought in what others sent; a
        # later delete on this device builds on it, not over it.
        self._observe(device)

    @rule(data=st.data())
    def zeroed_list_after_a_410_leaves_out_held_objects(self, data):
        """R12-N1 (review 12 of d70aba5): the server answers a device's pull
        with 410 and the pull from 0 with a list that leaves out folders and
        items the device holds (and the server still holds). R11-P0-4 deleted
        them, with their history: nothing in that unsigned list proves a
        delete. Every one stays as it was. (Named to sort last: the saved
        counterexamples keep fitting.)"""
        device = self._device(data)
        dev = self._command(device)
        db = dev.vault.db
        if int(db.get_meta("last_known_commit_seq") or 0) == 0:
            return
        held = sorted(
            row["id"] for table, extra in (("entries", ""), ("nodes", " AND t.parent_id IS NOT NULL"))
            for row in db.fetchall(
                f"SELECT t.id FROM {table} t JOIN object_server_seq s ON s.object_id = t.id "
                f"WHERE t.is_deleted = 0{extra}")
        )
        if not held:
            return
        hide = set(data.draw(st.lists(st.sampled_from(held), min_size=1, max_size=3, unique=True),
                             label="left out"))
        before = snapshot(dev.vault)
        client = dev.client
        real = client._request
        sent = {"gone": False}

        def lying(m, path, *args, **kwargs):
            if m == "GET" and path.startswith("/api/sync"):
                if not sent["gone"]:
                    sent["gone"] = True
                    raise ServerError(410, json.dumps({"detail": "compacted"}))
                reply = real(m, path, *args, **kwargs)
                if isinstance(reply, dict):
                    reply = {**reply, "objects": [
                        o for o in reply.get("objects") or [] if o.get("id") not in hide]}
                return reply
            return real(m, path, *args, **kwargs)

        client._request = lying
        try:
            try:
                result = client.pull()
            except REFUSALS as exc:
                result = {"refused": str(exc)}
        finally:
            client._request = real
        self.log.append(f"server: 410, then a list from 0 without {sorted(hide)} -> {device}: {result}")
        after = snapshot(dev.vault)
        for obj in hide:
            assert after.get(obj) == before.get(obj), (
                f"{device}: the server's list from 0 left out {obj}, which it still holds, and the device "
                f"took {before.get(obj)} to {after.get(obj)}\n" + self._trace())
        if sent["gone"] and "refused" not in result:
            coverage_event("a list from 0 leaves out held objects and the device keeps them")
        self._observe(device)

    def _withhold_archives_from_a_new_device(self) -> None:
        """Run 157: only the re-key archive ties a folder's new key to the one
        it retired, and both name the folder. A new device whose first pull
        lacks the archives must not take the retired key (the removed
        member's) for the folder's own."""
        archives = sorted(o["id"] for o in self.db._storage["vault_objects"]
                          if o.get("object_type") == "dek_archive" and not o.get("is_deleted"))
        if not archives:
            return
        name = self._token("fresh")
        try:
            with _withholding_rekey_archives():
                vault = self._new_vault(self.tmp / name)
        except REFUSALS as exc:
            self.log.append(f"server: withholds re-key archives from new device {name}: refused: {exc}")
            return
        coverage_event("server withholds re-key archives from a new device")
        # An archive names only the successor, so the honest new device's
        # binding is the reference (run 158). Review 13 (06c2adf, replay 1):
        # not for a folder deleted on the server, which no live key names:
        # each new device makes a local key of its own for its tombstone.
        stale = [(row["id"], row["dek_id"], self.fresh_bindings[row["id"]])
                 for row in vault.db.fetchall("SELECT id, dek_id FROM nodes WHERE is_deleted = 0")
                 if row["id"] in self.fresh_bindings and row["dek_id"] != self.fresh_bindings[row["id"]]]
        self.log.append(f"server: withholds re-key archives {archives} from new device {name}")
        vault.lock()
        assert not stale, (
            f"new device {name}: with the re-key archives withheld, folders (id, key, honest key) "
            f"{stale} took another key than on an honest new device\n" + self._trace())

    # ── server: time and backups ──

    @rule()
    def gc_tombstones(self):
        """The GC window passed for every tombstone the server holds now."""
        from server.app.main import _cleanup_tombstones

        objects = self.db._storage["vault_objects"]
        for obj in objects:
            if obj.get("is_deleted"):
                obj["modified_at"] = 0
        before = {obj["id"] for obj in objects}
        asyncio.run(_cleanup_tombstones(self.db, 0))
        gone = before - {obj["id"] for obj in self.db._storage["vault_objects"]}
        for obj in gone:
            self.collected[obj] = set(self.server_known.pop(obj, ()))
        self.log.append(f"server: tombstone GC collected {sorted(gone)}")

    @rule()
    def server_backup(self):
        self.backup = (copy.deepcopy(self.db._storage), copy.deepcopy(self.server_known))
        self.log.append("server: backup")

    def _note_envelopes_lost(self, before: dict, after: dict) -> None:
        """Capability run 871: the (member, DEK) envelopes a restore or a lost
        database took from the server — the only ones step 4 shares again."""
        def live(storage):
            return {(o.get("target_user_id"), o.get("parent_ref")) for o in storage.get("vault_objects", [])
                    if o["object_type"] == "envelope" and not o.get("is_deleted")}
        self.envelopes_lost_by_restore = getattr(self, "envelopes_lost_by_restore", set()) | (
            live(before) - live(after))

    def _note_grants_lost(self, rows, kept=()) -> None:
        """r12 sa (manual stateful-deep 48687804982): the grants (author,
        folder, member) among the team log records a restore or a lost log
        takes from the server (``rows`` without ``kept``). Their envelopes
        stay; an_envelope_goes_with_its_access lets one wait for the device
        that made the grant only if the grant is among these."""
        stays = {teamlog.record_hash({"body": r["body"], "sig": r["sig"]}) for r in kept}
        lost = getattr(self, "grants_lost_by_restore", set())
        for row in rows:
            if teamlog.record_hash({"body": row["body"], "sig": row["sig"]}) in stays:
                continue
            body = teamlog.parse_body(row["body"])
            if body["type"] == "access.set" and body["data"].get("level") in ("read", "write"):
                lost = lost | {(body["author"], body["data"]["folder"], body["data"]["user_id"])}
        self.grants_lost_by_restore = lost

    @precondition(lambda self: self.backup is not None)
    @rule()
    def server_restore(self):
        """The operator restores the server database from the last backup."""
        storage, server_known = copy.deepcopy(self.backup)
        # The team log records the restore takes from the server (goal #442).
        def hashes(rows):
            return {teamlog.record_hash({"body": r["body"], "sig": r["sig"]}) for r in rows}
        self.lost_by_restore = getattr(self, "lost_by_restore", set()) | (
            hashes(self.db._storage.get("team_log", [])) - hashes(storage.get("team_log", [])))
        self._note_grants_lost(self.db._storage.get("team_log", []), storage.get("team_log", []))
        self._note_envelopes_lost(self.db._storage, storage)
        self.accounts_lost_by_restore |= {u["id"] for u in self.db._storage["users"]} - {
            u["id"] for u in storage["users"]}
        self.db._storage.clear()
        self.db._storage.update(storage)
        # RC1 #528 rule (b): what the server lost stays lost; the devices take
        # the server's state (their copy goes to a file), nothing merges it back.
        lost = {e for ids in self.server_known.values() for e in ids} - {
            e for ids in server_known.values() for e in ids}
        if lost:
            coverage_event("a server restore loses what it had since the backup")
        self.traced |= lost
        self.server_known = server_known
        self.last_event_before_restore = len(self.events)
        # What GC took stays taken from the devices that dropped it (a full
        # resync leaves out what the server no longer had), even if the
        # backup still holds the tombstone.
        self.log.append("server: restored from backup")

    @precondition(lambda self: len(self.devices) < MAX_DEVICES)
    @rule()
    def connect_another_device(self):
        self._add_device("C")

    # ── a second process on the same vault (the GUI or 'mcp-serve' left open) ──

    @rule(data=st.data())
    def open_second_process(self, data):
        """It unlocks with the password of the moment and keeps that KEK in
        memory while the CLI goes on changing keys (review d615826 H4)."""
        device = self._pick(data, [d for d in self.devices if d not in self.second], "device")
        if device is None:
            return
        process = Vault(self.tmp / device)
        process.unlock(self.devices[device].password)
        self.second[device] = process
        self.log.append(f"{device}: second process unlocked")

    @precondition(lambda self: self.second)
    @rule(data=st.data(), op=st.sampled_from(["add folder", "add entry", "edit"]))
    def second_process_write(self, data, op):
        """A write from the second process: done under the keys the vault has
        now, or refused - never a key wrapped under a KEK the vault left."""
        device = data.draw(st.sampled_from(sorted(self.second)), label="device")
        process = self.second[device]
        name = self._token("E" if op != "add folder" else "F")
        if op == "add folder":
            parent = self._pick(data, self._folders(device) + ["ROOT"], "parent")
            action = lambda v: v.create_node(name, None if parent == "ROOT" else parent)  # noqa: E731
        else:
            target = self._pick(data, self._folders(device) if op == "add entry" else self._entries(device), "target")
            if target is None:
                return
            fields = [{"key": "password", "value": name, "sensitive": True}]
            action = (  # noqa: E731
                (lambda v: v.create_entry(target, name, fields)) if op == "add entry"
                else (lambda v: v.update_entry(target, name=name, fields=fields))
            )
        vault = self.devices[device].vault
        before = snapshot(vault)
        try:
            action(process)
        except VaultChangedElsewhere as exc:
            coverage_event("second process refused: keys changed elsewhere")
            self.log.append(f"{device}: second process {op} refused ({exc}); it is closed")
            with contextlib.suppress(Exception):
                process.lock()
            del self.second[device]
            assert snapshot(vault) == before, f"{device}: a refused write changed the vault\n" + self._trace()
            return
        coverage_event(f"second process {op}")
        self.log.append(f"{device}: second process {op} {name}")
        self._record_local_change(device, before, snapshot(vault))

    @precondition(lambda self: self.second)
    @rule(data=st.data())
    def second_process_pull(self, data):
        """A pull from the second process (review 7c10379): with a KEK the
        vault left it judged our new DEKs foreign for good. Refused, or done
        with no DEK of this vault's KEK on the foreign list."""
        device = data.draw(st.sampled_from(sorted(self.second)), label="device")
        process = self.second[device]
        vault = self.devices[device].vault
        client = SyncClient(process.db, self.url, process.keypair, process.db.get_meta("user_id"))
        client.set_dek_manager(process.dek_mgr)
        before = snapshot(vault)
        try:
            client.pull()
        except VaultChangedElsewhere as exc:
            coverage_event("second process pull refused: keys changed elsewhere")
            self.log.append(f"{device}: second process pull refused ({exc}); it is closed")
            with contextlib.suppress(Exception):
                process.lock()
            del self.second[device]
            assert snapshot(vault) == before, f"{device}: a refused pull changed the vault\n" + self._trace()
        except Exception as exc:  # the CLI's own pulls surface what the server says
            coverage_event(f"second process pull raised {type(exc).__name__}")
            self.log.append(f"{device}: second process pull raised {type(exc).__name__}: {exc}")
        else:
            coverage_event("second process pull")
            self.log.append(f"{device}: second process pull")
        # The harm itself, whatever the pull did (review run 182).
        self._assert_no_own_dek_foreign(device, "by the second process")
        self._pull(device)
        self._assert_no_own_dek_foreign(device, "after the vault's own pull")

    def _assert_no_own_dek_foreign(self, device: str, when: str) -> None:
        """No DEK the vault's KEK opens may sit on its foreign list: every
        later key change, re-key and unlock skips what is there."""
        vault = self.devices[device].vault
        foreign = set(vault.db.get_meta_json("foreign_dek_ids") or [])
        ours = [
            row["id"] for row in vault.db.fetchall("SELECT id, encrypted_dek, version FROM deks")
            if row["id"] in foreign
            and vault.dek_mgr.can_unwrap(row["id"], row["encrypted_dek"], row["version"])
        ]
        assert not ours, f"{device}: own DEKs {ours} marked foreign {when}\n" + self._trace()

    # ── the AI kill switch (review 10 sections 6 and 8 point 7) ──

    @rule(data=st.data())
    def ai_on(self, data):
        """'sezam ai on' with the password: the owner confirms the server the
        vault syncs with. A refusal (the switch moved meanwhile) leaves it off."""
        device = self._pick(data, sorted(self.devices), "device")
        vault = self.devices[device].vault
        try:
            ai_access.enable(vault, "state machine", confirmed_server=self.url)
        except (RuntimeError, PermissionError, ValueError) as exc:
            coverage_event(f"ai on refused: {type(exc).__name__}")
            self.log.append(f"{device}: ai on refused ({exc})")
            return
        coverage_event("ai on")
        self.ai_braked.discard(device)
        self.log.append(f"{device}: ai on")

    @rule(data=st.data(), held=st.booleans(), down=st.booleans())
    def ai_off(self, data, held, down):
        """'sezam ai off' in whatever state the vault and the server are: with
        another program holding the vault's write lock (R17-N3) and/or the
        server unreachable. It never raises and the switch is off at once,
        at a new epoch; with the lock free and the server up the 'off' is
        anchored there too. ai_stays_off then holds it through every later
        step (a pull, a restore, a key change) until an 'ai on'."""
        from tests.test_r17_n3_brake_under_held_lock import _another_program_writes

        device = self._pick(data, sorted(self.devices), "device")
        vault = self.devices[device].vault
        before = ai_access.read_state(vault).epoch
        send_all, timeout = control.send_all, oplock.DEFAULT_TIMEOUT
        control.send_all = lambda *a, **k: []  # no broker runs here
        oplock.DEFAULT_TIMEOUT = 2.0
        self.server.liar.down = down
        try:
            with _another_program_writes(vault.db.path.parent) if held else contextlib.nullcontext():
                result = control.pull_brake(vault, "cli")
        finally:
            self.server.liar.down = False
            control.send_all, oplock.DEFAULT_TIMEOUT = send_all, timeout
        state = ai_access.read_state(vault)
        where = f"{device} (lock {'held' if held else 'free'}, server {'down' if down else 'up'})"
        assert not result.state.enabled and not state.enabled, f"{where}: AI still on\n" + self._trace()
        assert state.epoch > before, f"{where}: the off kept epoch {before}\n" + self._trace()
        if not held and not down and ai_access.anchor_expected(vault):
            if self._keys_rotated_elsewhere(vault):
                # Another device of the account rotated its keys: this one signs
                # in only after the password takes them over, so the 'off' stays
                # here and says why it is not on the server.
                assert result.unanchored and "stale" in result.unanchored, (
                    f"{where}: off on a device with stale keys not reported: {result.unanchored}\n"
                    + self._trace())
            elif (result.unanchored and "identity_key_retired" in result.unanchored
                  and self._rotation_the_log_waits_for(skip=device) is not None):
                # R12 seed 120504 (TeamLogMachine, rerun on e2019e4): this
                # device holds the key the log retired and reseeded the lost
                # server, so it still signs in on that key; it waits for the
                # sibling's rotation as its sync does (_waits_for_sibling_rotation).
                # The 'off' stays here, refused with the cause; the brake
                # anchors once the rotation goes out and this device takes it over.
                coverage_event("an 'off' waits for a sibling's rotation the log names")
            else:
                assert result.unanchored is None, f"{where}: off not anchored: {result.unanchored}\n" + self._trace()
        coverage_event(f"ai off, lock {'held' if held else 'free'}, server {'down' if down else 'up'}"
                       f"{', unanchored' if result.unanchored else ''}")
        self.ai_braked.add(device)
        self.log.append(f"{device}: ai off at {state.epoch}, lock {'held' if held else 'free'}, "
                        f"server {'down' if down else 'up'}{', unanchored' if result.unanchored else ''}")

    @staticmethod
    def _keys_rotated_elsewhere(vault) -> bool:
        try:
            org_recovery_server._client(vault).authenticate()
        except KeyEpochStale:
            return True
        return False

    @invariant()
    def no_device_loses_key_material(self):
        """R1 (plan WP2 3.8, D3): no device loses key material it opened.
        Per vault file: (a) its kept keys only grow, a kept key's bytes
        change only with its wrap (a new KEK, its binding written once), and
        a quarantine is never lifted; (b) every key unlock_dek returned since
        the last check, outside a transaction or inside one that committed,
        is kept, or still opens here (it is kept before anything prunes what
        opens it). A key the log no longer lets the account open is refused,
        not lost. No exemption: the machine never runs an explicit purge. A
        key opened only inside a transaction that rolled back (a pull refused
        as a rollback) is not counted: the device never held it."""
        before_all = self.__dict__.setdefault("_kept_before", {})
        waiting = self.__dict__.setdefault("_opened_unkept", {})
        holders = [(name, dev.vault) for name, dev in sorted(self.devices.items())] + [
            (f"member {m.name}", m.vault) for m in self.members.values() if m.vault is not None]
        # R1 on the phone (plan WP10, review C11): its key store only grows,
        # a kept key's bytes change only with its wrap (a new KEK: the row's
        # kek_id names it) and a quarantine is never lifted. The phone has no
        # unlock_dek hook: part (b) is the desktops' alone.
        phone_db = None if self.phone is None else self.phone.work / "app" / "vault" / "sezam_vault.db"
        if phone_db is not None and phone_db.exists():
            kept = _kept_keys(str(phone_db))
            for slot, (dek_id, kek_id, binding, mac, state) in before_all.get(str(phone_db), {}).items():
                now = kept.get(slot)
                assert now is not None and now[0] == dek_id, (
                    f"P: kept key {dek_id} is gone from its key store\n" + self._trace())
                assert now[3] == mac or now[1] != kek_id or now[2] != binding, (
                    f"P: kept key {dek_id} changed its bytes under the same KEK\n" + self._trace())
                assert state != "quarantined" or now[4] == "quarantined", (
                    f"P: the quarantine of kept key {dek_id} was lifted\n" + self._trace())
            before_all[str(phone_db)] = kept
        for name, vault in holders:
            path = str(vault.db.path)
            kept = _kept_keys(path)
            for slot, (dek_id, kek_id, binding, mac, state) in before_all.get(path, {}).items():
                now = kept.get(slot)
                assert now is not None and now[0] == dek_id, (
                    f"{name}: kept key {dek_id} is gone from its key store\n" + self._trace())
                assert now[3] == mac or now[1] != kek_id or now[2] != binding, (
                    f"{name}: kept key {dek_id} changed its bytes under the same KEK\n" + self._trace())
                assert state != "quarantined" or now[4] == "quarantined", (
                    f"{name}: the quarantine of kept key {dek_id} was lifted\n" + self._trace())
            before_all[path] = kept
            ids = {row[0] for row in kept.values()}
            due = (waiting.get(path, set()) | _OPENED_KEYS.pop(path, set())) - ids
            still = set()
            if not vault.is_unlocked:
                waiting[path] = due
                continue
            # A manager of its own: the check leaves nothing in the device's cache.
            probe = DEKManager(vault.db, bytearray(vault.dek_mgr._kek), vault.dek_mgr._identity)
            try:
                for dek_id in sorted(due):
                    try:
                        _REAL_UNLOCK_DEK(probe, dek_id)
                    except TeamKeyRefused:
                        pass  # refused by the log it holds now, not lost: checked again later
                    except (KeyError, CryptoError, ValueError) as exc:
                        raise AssertionError(
                            f"{name}: opened key {dek_id} before, kept it nowhere, and it opens no more"
                            f" ({exc!r})\n" + self._trace()) from exc
                    still.add(dek_id)
            finally:
                probe.zeroize()
            waiting[path] = still

    @invariant()
    def ai_stays_off(self):
        for device in sorted(self.ai_braked & set(self.devices)):
            assert not ai_access.read_state(self.devices[device].vault).enabled, (
                f"{device}: AI access is on again after 'ai off' without an 'ai on'\n" + self._trace())

    @rule(data=st.data())
    def settle(self, data):
        # Nightly run on 782dde8 (second admin, FlakyStrategyDefinition): the
        # number of conflicts a settle meets can differ between two runs of the
        # same steps, and one draw per conflict made the draws differ too. The
        # choices are drawn up front, always the same number of them.
        keeps = data.draw(st.lists(st.sampled_from(["local", "server"]), min_size=8, max_size=8),
                          label="keep (n-th conflict)")
        order: dict[str, int] = {}
        self._settle(lambda obj: keeps[order.setdefault(obj, len(order)) % len(keeps)])

    # ── invariants ──

    def _discard_changes_for_departed_members(self, device: str) -> None:
        """The way out 'sezam team-log queue' shows for a change set aside as
        not_active: its member left the team (another admin device removed
        them) before this device's change went out (deep run, R16-Z SM15).
        'sezam team-log discard N' drops that change alone, 'sezam team-log
        retry' sends again the folder keys made with it.

        Review f474fc4 R18-M5 (deep case 0): any other set-aside change gets
        the way out its pending state names, 'sezam team-log retry', which
        drops one the log can never take (folder_key_moved,
        removed_meanwhile) and queues the rest again. One the retry sets
        aside again keeps the settle red."""
        client = self.devices[device].client
        aside = client.set_aside_team_changes()
        moot = [n for n, item in enumerate(aside, 1)
                if item["reason"].endswith(": not_active") and not item["reason"].startswith("goes with")]
        if moot:
            client.discard_set_aside_team_changes(moot)
            self.log.append(f"{device}: team-log discard {moot} (their member left the team)")
        if client.set_aside_team_changes():
            self.log.append(f"{device}: team-log retry -> {client.retry_set_aside_team_changes()}")

    def _delete_what_was_deleted_elsewhere(self, device: str) -> None:
        """R12-N1: the way out 'sezam status' names for a folder or item a list
        from 0 (after a 410) left out: deleted on another device meanwhile (its
        tombstone collected), the user deletes it here too."""
        db = self.devices[device].vault.db

        def held(obj: str) -> bool:
            return db.fetchone("SELECT 1 FROM entries WHERE id = ? AND is_deleted = 0 UNION ALL "
                               "SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 0", (obj, obj)) is not None

        for obj in db.get_meta_json("not_in_servers_full_list") or []:
            if obj not in self.collected or not held(obj):
                continue
            coverage_event("an object deleted elsewhere and left out of a list from 0 is deleted here too")
            node = db.fetchone("SELECT 1 FROM nodes WHERE id = ?", (obj,)) is not None
            self._local(device, f"delete {obj} (deleted elsewhere; not in the server's full list)",
                        lambda v, o=obj: v.delete_node(o) if node else v.delete_entry(o))

    def _settle(self, choose) -> None:
        self.log.append("-- settle --")
        # The devices whose push refused their pending re-key in this settle,
        # and the access its abandon dropped (_push).
        self.rekey_refused_in_settle: set[str] | None = set()
        self.abandoned_access: list[dict] = []
        self.brought_back: dict[str, set[str]] = {}  # member -> the keys whose envelopes waited for them
        for _ in range(SETTLE_ROUNDS):
            for user_id in self._member_desktops():
                self._member_sync(user_id)
            for device in sorted(self.devices):
                self._delete_what_was_deleted_elsewhere(device)
                self._push(device)
                self._sync_the_key_holders(device)
                self._pull(device)
                if device in self.resync_due:
                    self._full_resync(device)
                for conflict in self.devices[device].client.get_pull_conflicts():
                    self._resolve(device, conflict["id"], choose(conflict["id"]))
                self._discard_changes_for_departed_members(device)
                self._bring_back_who_a_device_waits_for(device)
            if self.web is not None:
                self._web_settle()
            if self.phone is not None:
                self._phone_sync("server")
            for device in sorted(self.devices):
                self._pull(device)
            if self.web is not None and not self.web_ended:
                self._web_pulled(self._web_do("refresh", "refresh", confirm=True))
            if self.phone is not None:
                self._phone_sync("server")
            # Quiet only when the one pending-state module lists nothing: the
            # machine knows every password, so each state has its way out here.
            quiet = (not self.resync_due and not self._waiting_members() and self._web_quiet()
                     and self._phone_quiet()) and all(
                not _dirty_ids(dev.vault)
                and dev.client.dirty_object_count() == 0
                and not [s for s in pending_states(dev.vault) if s.key not in self.ADVISORY]
                and not rekey_batch(dev.vault.db)  # an identity rotation's too
                for dev in self.devices.values()
            )
            views = {name: _live(snapshot(dev.vault)) for name, dev in self.devices.items()}
            if self.web is not None and not self.web_ended:
                views[WEB] = self._web_snap(self.web_view)
            if self.phone is not None:
                views[PHONE_DEVICE] = self._phone_snap(self.phone_view)
            if quiet and len({repr(sorted(v.items())) for v in views.values()}) == 1:
                break
        else:
            details = {
                name: {
                    "dirty": sorted(_dirty_ids(dev.vault)),
                    "pending": {s.key: f"{s.summary} Way out: {s.resolve}" for s in pending_states(dev.vault)},
                }
                for name, dev in self.devices.items()
            }
            for user_id in self._waiting_members():
                details[self.members[user_id].name] = "waits for the team log records the server lost"
            if self.web is not None:
                details[WEB] = {"session ended": self.web_ended, "dirty": self.web_view.get("dirty"),
                                "conflicts": self.web_view.get("conflicts")}
            if self.phone is not None:
                details[PHONE_DEVICE] = {k: self.phone_view.get(k) for k in ("session", "dirty", "conflicts")}
            raise AssertionError(
                f"sync did not settle in {SETTLE_ROUNDS} rounds: {details}\n"
                + _diff_views(views) + "\n" + self._trace()
            )
        self.rekey_refused_in_settle = None
        self._check_web_set_aside_held()
        self._check_the_abandon_dropped_no_access()
        self._check_members()
        self._check_member_desktops()
        self._check_who_was_brought_back()
        self._check_nothing_lost()
        self._check_devices_unlock()
        self._check_org_recovery_told()
        self._check_served_blobs_have_served_keys()
        self._check_the_wraps_the_restore_took()

    def _check_served_blobs_have_served_keys(self) -> None:
        """Plan WP4, critique C3: after every settle, every folder and item
        the server serves (live or in the trash) is sealed with a key the
        server serves as a ``dek`` object. A reseed or a restore that put a
        copy back without its key left it readable only on the devices that
        held the key (d11-saq2, sar2): a new device of the account, the web
        and the phone never opened it. Stricter than the plan's "or reachable
        through archives": a desktop holds an archive only beside the key
        object it names (dek_archive.replaced_by REFERENCES deks), and reads
        a key by its row."""
        objects = self.db._storage["vault_objects"]
        keys = {o["id"] for o in objects if o.get("object_type") == "dek" and not o.get("is_deleted")}
        def sealed_with(obj: dict) -> str:
            payload = bytes(obj["payload"])
            meta = payload[4:4 + int.from_bytes(payload[:4], "big")] if obj["object_type"] == "entry" else payload
            return bytes_to_ulid(parse_envelope(meta).dek_id)

        missing = [
            (obj["id"], obj["object_type"], bool(obj.get("is_deleted")), sealed_with(obj))
            for obj in objects if obj.get("object_type") in ("node", "entry") and obj.get("payload")
            and sealed_with(obj) not in keys
        ]
        assert not missing, (
            f"the server serves copies sealed with keys it does not serve (id, type, deleted, key): "
            f"{missing}\n" + self._trace())

    def _sync_the_key_holders(self, device: str) -> None:
        """Plan WP6 (d11 saq1): the user follows the way out a wait for a key
        held elsewhere names ('waits_for_key_held_elsewhere'): the device of
        this account that holds the key syncs (its full resync when it asks
        for one, which sends a key the server lost). A key no device and no
        active member's desktop holds is lost for good (x1); a removed
        member's desktop or a quarantined copy does not count (review 1 N3)."""
        def holds(vault, key: str) -> bool:
            return bool(vault.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (key,))
                        or vault.db.fetchone("SELECT 1 FROM key_store WHERE id = ? AND state = 'held'", (key,)))

        states = [s for s in pending_states(self.devices[device].vault) if s.key == "waits_for_key_held_elsewhere"]
        for key in sorted({k for s in states for k in re.findall(r"\bkey ([0-9A-Z]{26})\b", s.summary)}):
            own = [name for name, other in sorted(self.devices.items()) if name != device and holds(other.vault, key)]
            members = [self.members[u].name for u in self._active_members()
                       if self.members[u].vault is not None and holds(self.members[u].vault, key)]
            assert own or members, f"{device}: waits for key {key}, which no device holds\n" + self._trace()
            if own:
                coverage_event("the settle syncs the device that holds a key another waits for")
            for name in own:
                self.log.append(f"{device}: waits for key {key}; {name} syncs")
                self._push(name)
                if name in self.resync_due:
                    self._full_resync(name)

    def _bring_back_who_a_device_waits_for(self, device: str) -> None:
        """R13 i18 (TeamLogMachine, seed 140002): the user follows the way out
        a wait for a member's account names ('envelopes_wait_for_rejoin'): the
        member runs 'sezam server rejoin' on their desktop. A restored server
        lacks an account made after the backup; the key of a folder shared
        with it goes back with the device's full resync, its envelope waits.

        Only while the wait is what it says: the server has no such account, a
        restore took it (it is not gone any other way), and the server's log
        still gives the member the key. Any other wait stays, and the settle
        ends red. The notice names the member, the restore and both ways out
        (the rejoin; the removal of one who does not come back)."""
        vault = self.devices[device].vault
        waiting = pending_store.envelopes_waiting_for_rejoin(vault.db)
        if not waiting:
            return
        state = teamlog.replay(self._server_log())
        came = False
        for user_id in sorted(set(waiting.values())):
            keys = {row["dek_id"] for envelope in sorted(waiting) for row in vault.db.fetchall(
                "SELECT dek_id FROM access_envelopes WHERE id = ? AND user_id = ?", (envelope, user_id))}
            keys = {key for key in keys if teamlog.may_hold_key(state, user_id, key)}
            if not (keys and self._member_status(user_id) is None and user_id in self.accounts_lost_by_restore):
                continue
            name = self.members[user_id].name
            [told] = [s for s in pending_states(vault) if s.key == "envelopes_wait_for_rejoin"]
            assert (user_id in told.summary and "restored from a backup" in told.summary
                    and "'sezam server rejoin'" in told.resolve and "'sezam revoke-user USER_ID'" in told.drop), (
                f"{device}: waits for {name}'s account and does not say what to do: {told}\n" + self._trace())
            coverage_event("the settle brings back a member whose account a restore took")
            self.log.append(f"{device}: {len(keys)} grant(s) wait for {name}, who runs server rejoin")
            self._rejoin(user_id)
            self.brought_back.setdefault(user_id, set()).update(keys)
            # The next push has to send these; the admin does not share them again.
            self.envelopes_lost_by_restore -= {(user_id, key) for key in keys}
            came = True
        if came:
            self._share_again_what_the_server_lost(device)  # step 4, for the grants that did not wait

    def _check_who_was_brought_back(self) -> None:
        """Each member the settle brought back opens, on their own desktop,
        every folder whose envelope waited for them (on its current key, while
        the log gives it to them), and no device waits for them any more."""
        state = teamlog.replay(self._server_log()) if self.brought_back else None
        for user_id, keys in sorted(self.brought_back.items()):
            member = self.members[user_id]
            waits = [name for name, dev in sorted(self.devices.items())
                     if user_id in pending_store.envelopes_waiting_for_rejoin(dev.vault.db).values()]
            assert not waits, f"{waits} still wait for {member.name}, who came back\n" + self._trace()
            for folder in sorted({state.dek_index[key][0] for key in keys}):
                key = teamlog.current_key(state, folder)
                if not teamlog.may_hold_key(state, user_id, key):
                    continue  # a change that waited took it back while the settle ran
                try:
                    member.vault.dek_mgr.unlock_dek(key)
                except (CryptoError, ValueError, RuntimeError) as exc:
                    raise AssertionError(
                        f"{member.name} came back and does not open {folder}, whose grant waited for them "
                        f"(key {key}): {exc!r}\n" + self._trace()) from exc

    def _check_the_abandon_dropped_no_access(self) -> None:
        """Plan WP0 (b): a re-key batch the settle dropped ('sezam abandon-rekey',
        _push) may carry a grant (R13 deep d9-sa92: an access.set waiting with
        its envelope). The log still gives the member that folder at that
        level, unless it no longer names the member as active or the folder.
        Dropped silently, a grant of a folder the member never had fails
        _check_members; a level that the dropped one changed fails here."""
        dropped, self.abandoned_access = self.abandoned_access, []
        state = teamlog.replay(self._server_log()) if dropped and self._server_log() else None
        for change in dropped:
            member = state.members.get(change["user_id"]) if state is not None else None
            if member is not None and member.active and change["folder"] in state.folders:
                held = state.access.get(change["folder"], {}).get(change["user_id"])
                assert held == change["level"], (
                    f"the 'sezam abandon-rekey' the settle took dropped {change['user_id']}'s "
                    f"{change['level']} access to {change['folder']} (the log gives {held!r})\n" + self._trace())

    def _removed_unknown_to_the_server(self) -> set[str]:
        """Members removed by the authority whose accounts the server no longer
        knows (status None); without a team log the server's status is all."""
        return set()

    def _check_members(self) -> None:
        """A revoked member holds no key to anything live; an active one opens
        every envelope of theirs and still has every folder shared with them."""
        self._note_removals_that_landed()
        unknown_removed = self._removed_unknown_to_the_server()
        reference = self.devices[sorted(self.devices)[0]].vault
        objects = self.db._storage.get("vault_objects", [])
        live = [o for o in objects if not o.get("is_deleted")]
        content_dek: dict[str, str] = {}
        for obj in live:
            if obj["object_type"] in ("node", "entry") and obj.get("parent_ref") is not None:
                payload = bytes(obj["payload"])
                if obj["object_type"] == "entry":
                    payload = payload[4:4 + int.from_bytes(payload[:4], "big")]
                content_dek[obj["id"]] = bytes_to_ulid(parse_envelope(payload).dek_id)
        for user_id, member in sorted(self.members.items()):
            envelopes = [o for o in live if o["object_type"] == "envelope"
                         and o.get("target_user_id") == user_id]
            status = self._member_status(user_id)
            if status is None and user_id in unknown_removed:
                # R13 removed-holds-key (pin-reconcile review 1, B1): a member
                # the server's log removed and a reseeded server no longer
                # knows is as removed as a revoked one: no live envelope, no
                # key of a live object (a grant the server lost gave m6 F1's).
                assert not envelopes, (
                    f"removed member {member.name} (unknown to the server) still has live envelopes "
                    f"{[o['id'] for o in envelopes]}\n" + self._trace()
                )
                exposed = sorted(o for o, dek in content_dek.items()
                                 if dek in self.member_deks[user_id] and o not in self.forged_by_made_up)
                assert not exposed, (
                    f"removed member {member.name} (unknown to the server) holds the key of live objects "
                    f"{exposed}\n" + self._trace()
                )
            if user_id in self.revoked and status == "revoked":
                assert not envelopes, (
                    f"revoked member {member.name} still has live envelopes "
                    f"{[o['id'] for o in envelopes]}\n" + self._trace()
                )
                # Seed 626262: what an account the server made up wrote under
                # the folder's old key holds no secret of anybody's, and every
                # device refuses it (no_folder_a_made_up_account_wrote): no
                # re-key ever reseals it on the server.
                exposed = sorted(o for o, dek in content_dek.items()
                                 if dek in self.member_deks[user_id] and o not in self.forged_by_made_up)
                assert not exposed, (
                    f"revoked member {member.name} holds the key of live objects {exposed}\n" + self._trace()
                )
                continue
            if status != "active":
                continue
            member_keys: dict[str, bytes] = {}
            for envelope in envelopes:
                dek = None
                for pk in self.admin_pks | getattr(self, "member_pks", set()):
                    with contextlib.suppress(Exception):
                        dek = bytes(open_envelope(bytes(envelope["payload"]), member.encryption_sk, pk))
                        break
                assert dek is not None, (
                    f"member {member.name} cannot open envelope {envelope['id']} "
                    f"(DEK {envelope.get('parent_ref')})\n" + self._trace()
                )
                try:
                    expected = bytes(reference.dek_mgr.unlock_dek(envelope["parent_ref"]))
                except CryptoError:
                    # Seed in test_review10_stateful_seeds: B's grant on the
                    # folder's key raced A's re-key, which replaced that key
                    # and withdrew every envelope on it A held, its own too.
                    # The member keeps the grant (an active member's leftover
                    # stays, review d615826 H2) and has the folder on the new
                    # key (checked below); nobody here holds the old key.
                    team = self.devices[sorted(self.devices)[0]].client.team_state()
                    folder, gen = (team.dek_index if team else {}).get(envelope["parent_ref"], (None, -1))
                    assert folder is not None and gen < len(team.folders[folder]) - 1, (
                        f"envelope {envelope['id']} of {member.name} is on DEK "
                        f"{envelope.get('parent_ref')}, which nobody here opens\n" + self._trace()
                    )
                    expected = dek
                assert dek == expected, (
                    f"envelope {envelope['id']} of {member.name} holds another key than "
                    f"DEK {envelope.get('parent_ref')}\n" + self._trace()
                )
                member_keys[envelope["parent_ref"]] = dek
            if user_id in self.revoked:
                continue  # a server restore brought the member back: not a grant this run made
            shared = {o.get("parent_ref") for o in envelopes}
            for folder in sorted(self.granted[user_id]):
                row = reference.db.fetchone(
                    "SELECT dek_id FROM nodes WHERE id = ? AND is_deleted = 0", (folder,)
                )
                if row is None:
                    continue
                assert row["dek_id"] in shared, (
                    f"member {member.name} lost the shared folder {folder}: no live envelope for "
                    f"its DEK {row['dek_id']}\n" + self._trace()
                )
            self._check_member_reads(member, member_keys, reference, live, content_dek)

    def _check_member_reads(self, member, member_keys, reference, live, content_dek) -> None:
        """Every live item sealed under a granted folder's key (its entries, its
        subfolders' names, the content of subfolders sharing its DEK; not tier-2
        entries) opens on the server with a key from the member's envelopes."""
        folder_deks = {
            row["dek_id"]
            for folder in self.granted[member.user_id]
            for row in reference.db.fetchall(
                "SELECT n.dek_id FROM nodes n JOIN deks d ON d.id = n.dek_id "
                "WHERE n.id = ? AND n.is_deleted = 0 AND d.node_id = n.id", (folder,)
            )
        }
        for obj in live:
            if obj["id"] not in content_dek:
                continue
            parent = reference.db.fetchone(
                "SELECT dek_id FROM nodes WHERE id = ? AND is_deleted = 0", (obj["parent_ref"],)
            )
            if parent is None or parent["dek_id"] not in folder_deks:
                continue
            dek_id = content_dek[obj["id"]]
            scope = reference.db.fetchone("SELECT scope FROM deks WHERE id = ?", (dek_id,))
            if obj["object_type"] == "entry" and scope is not None and scope["scope"] == "tier2":
                continue
            assert dek_id in member_keys, (
                f"member {member.name} cannot decrypt {obj['object_type']} {obj['id']} in a "
                f"folder shared with them: it is under DEK {dek_id}, their envelopes hold "
                f"{sorted(member_keys)}\n" + self._trace()
            )
            payload = bytes(obj["payload"])
            kind = BlobKind.NODE_META
            if obj["object_type"] == "entry":
                payload = payload[4:4 + int.from_bytes(payload[:4], "big")]
                kind = BlobKind.ENTRY_META
            try:
                open_sealed(payload, member_keys[dek_id], obj["id"], obj["version"], kind, deleted=False)
            except Exception as exc:  # noqa: BLE001
                raise AssertionError(
                    f"member {member.name} holds DEK {dek_id} but {obj['object_type']} "
                    f"{obj['id']} v{obj['version']} does not open with it: {exc!r}\n" + self._trace()
                ) from exc

    def _check_devices_unlock(self) -> None:
        """Every device opens with the password the account has now."""
        account = self._account_password()
        for name, dev in sorted(self.devices.items()):
            assert dev.password == account, (
                f"{name} still unlocks with {dev.password!r}, the account's password is "
                f"{account!r}, and nothing asked to take the change over\n" + self._trace()
            )
            dev.vault.lock()
            try:
                dev.vault.unlock(dev.password)
            except Exception as exc:
                raise AssertionError(
                    f"{name} does not unlock with {dev.password!r}: {exc!r}\n" + self._trace()
                ) from exc
            dev.client = self._new_client(dev.vault)
        if self.web is not None:
            # A new tab on the same browser signs in with it and shows the same.
            shown = self._web_snap(self.web_view)
            self._web_reload()
            assert self._web_snap(self.web_view) == shown, (
                "W: a reload shows another vault\n"
                + _diff_views({"before": shown, "after reload": self._web_snap(self.web_view)})
                + "\n" + self._trace()
            )

    def _check_nothing_lost(self, only: str | None = None) -> None:
        """Every change, or those made on the desktop of the member ``only``."""
        admins = snapshot(self.devices[sorted(self.devices)[0]].vault)
        # What a member wrote on their desktop is theirs: the admins hold no
        # key for it, so it is checked on that desktop.
        members = {m.name: self._member_snap(m) for m in self.members.values() if m.vault is not None}
        # Manual stateful-deep 46992891479 (SecondAdminMachine@69): what a
        # second admin wrote in a team folder the admins hold; back as a member
        # it lost that folder's key (A's re-key after the handover), so its
        # copy no longer opens there (_check_member_desktops checks what must).
        sealed_away = {
            m.name: {r["id"] for t in ("nodes", "entries") for r in m.vault.db.fetchall(f"SELECT id FROM {t}")}
            - set(members[m.name]) for m in self.members.values() if m.vault is not None}
        for event in self.events.values():
            if event.kind == "genesis" or only not in (None, event.device):
                continue
            reference = members.get(event.device, admins)
            if event.obj not in reference and event.obj in sealed_away.get(event.device, ()):
                coverage_event("a former admin's write in a folder it lost is checked on the admins'")
                reference = admins
            final = reference.get(event.obj)
            if event.id in self.traced:
                continue  # discarded in a conflict the user resolved
            if event.obj in self.collected and (
                event.id in self.collected[event.obj]
                # Run on d994f32: or a full resync of a device that deleted it
                # too sent its own tombstone again (other content, still deleted).
                or ((final is None or not final[0]) and (not event.state[0] or self._deleted_later(event)))
            ):
                continue  # the delete it led to (or was) aged out of the server
            assert final is not None, (
                f"{event.obj} ({event.state}) written on {event.device} is gone everywhere\n"
                + self._trace()
            )
            closure = self._closure(event.obj, final)
            if event.id in self.traced or event.id in closure:
                continue
            if self.producers[(event.obj, event.state)] & closure:
                # Another device wrote the very same state (both deleted the
                # same entry) and the settled state builds on that: the same.
                continue
            if not event.state[0] and not final[0] and self.producers.get(
                (event.obj, (True,) + tuple(event.state[1:])), set()
            ) & closure:
                # Two deletes, one over a later edit: the trash keeps the
                # newer content and this delete carried nothing newer.
                continue
            if not final[0] and final[1] == event.state[1] and (
                not event.state[0] or self._deleted_later(event)
            ):
                # Deleted here and elsewhere with the same content (the other
                # device through a parent folder): only the place in the trash
                # differs, and a move this device deleted afterwards with it.
                continue
            if (
                event.kind == "auto"
                and event.state[2] == "ROOT"
                and final[2] in reference
                and (final[:2] == event.state[:2] or any(
                    self.events[e].kind == "write" and self.events[e].obj == event.obj
                    and self.events[e].state[:2] == event.state[:2] for e in closure
                ))
            ):
                # The sync hung an orphan below the root while its folder was
                # gone; the folder came back and holds it again, same content.
                # Seed 858585 on 4b961eb: or content another device edited
                # later, on top of the write the orphan showed (never sent).
                continue
            if not event.state[0] and final[0]:
                # A delete undone (e.g. a folder another device saved work in
                # meanwhile comes back): nothing is lost, the item is visible.
                continue
            raise AssertionError(
                f"{event.device}'s change of {event.obj} to {event.state} was lost without a "
                f"conflict: the settled state is {final}\n" + self._trace()
            )

    def _deleted_later(self, event: Event) -> bool:
        """A delete of the same object was made knowing this write."""
        return any(
            other.obj == event.obj and not other.state[0] and event.id in other.known
            for other in self.events.values()
            if other.id != event.id
        )

    def _check_new_device_matches(self) -> None:
        expected = _live(snapshot(self.devices[sorted(self.devices)[0]].vault))
        vault = self._new_vault(self.tmp / "fresh")
        try:
            self.fresh_bindings = {row["id"]: row["dek_id"]
                                   for row in vault.db.fetchall("SELECT id, dek_id FROM nodes WHERE is_deleted = 0")}
            fresh = snapshot(vault)
            got = _live(fresh)
            assert got == expected, (
                "a new device sees a different vault\n"
                + _diff_views({"settled": expected, "new device": got}) + "\n" + self._trace()
            )
            # Plan WP4: and it reads everything the account reads, the trash
            # included (d11-saq2: tombstones under a key only the reseeding
            # device held).
            reads = {name: snapshot(dev.vault) for name, dev in sorted(self.devices.items())}
            unread = {
                obj: state for obj, state in fresh.items() if state[1].startswith("<unreadable")
                and any(obj in view and not view[obj][1].startswith("<unreadable") for view in reads.values())
            }
            assert not unread, (
                f"a new device cannot read what a device of the account reads: {unread}\n" + self._trace())
        finally:
            vault.lock()


def _diff_views(views: dict[str, dict]) -> str:
    lines = []
    objects = sorted(set().union(*(v.keys() for v in views.values())))
    for obj in objects:
        states = {name: view.get(obj) for name, view in views.items()}
        if len(set(states.values())) > 1:
            lines.append(f"  {obj}: {states}")
    return "differences:\n" + ("\n".join(lines) or "  (none)")


@pytest.fixture(scope="module")
def loopback_server(tmp_path_factory):
    server = _Server(tmp_path_factory.mktemp("sm_server"))
    yield server
    server.close()


# What a forger signs with (the state machine's _forge, _forge_history). A
# record a device of the run signs goes through teamlog.sign_record, which the
# machine watches (TeamLogMachine.signed_by_a_device).
_FORGER_SIGNS = teamlog.sign_record


class TeamLogMachine(SyncMachine):
    """The organisation with its team log (review e443cbc R15, goal #429;
    ROOT_CAUSE_PLAN S6): the first invitation founds the log, the admin adds
    every member it approves, every member confirms the founder's fingerprint,
    and grants, revocations, rotations and appointments go through the log.
    There is no organisation of several accounts without one."""

    # R12-N1's rule runs in SyncMachine only: one more rule here took this
    # machine's (and SecondAdminMachine's) rule count past a power of two,
    # which changes the shape of every saved counterexample
    # (property_seeds.txt) - "named to sort last" is not enough.
    zeroed_list_after_a_410_leaves_out_held_objects = None

    def __init__(self):
        # Members whose last sync stopped because the server's log went back
        # (a restored server): they wait, fail-closed, until an admin device
        # puts the lost records back; a settle does not end while one waits.
        self.waiting: set[str] = set()
        # Members whose confirm-founder was refused (the admin's shown key is
        # not in the log yet); they ask again before their next sync.
        self.unconfirmed: set[str] = set()
        # R13 tl4: the hash of every log record a device's own code signed in
        # this run (the desktop's; the web and the phone sign no record a
        # forger here makes). A record is its bytes: what a forger signed with
        # a stolen key and the key's owner later signs itself is one record.
        self.signed_by_a_device: set[str] = set()

        def device_signs(body: dict, signing_key: SigningKey) -> dict:
            record = _FORGER_SIGNS(body, signing_key)
            self.signed_by_a_device.add(teamlog.record_hash(record))
            return record

        teamlog.sign_record = device_signs
        super().__init__()

    def _waits_for_lost_log(self, device: str, exc: Exception) -> bool:
        """INV-8 for the admin's own devices (deep run on 8914bac): one that
        pins the log without a copy of it (the account keys it took over carry
        the confirmed genesis) cannot put back a log the server lost, and
        forgets no pin on its own; it waits, fail-closed, for a device holding
        the log (INV-7). One holding a copy puts it back and does not wait."""
        from sezam.vault.sync_common import AdminWaitsForTeamLog
        from sezam.vault.team_log_local import TeamLogMismatch

        if (not self._server_log() and isinstance(exc, AdminWaitsForTeamLog)
                and not self.devices[device].vault.db.fetchall("SELECT seq FROM team_log LIMIT 1")):
            # S6.3: without the log, the server takes nobody as the admin next
            # to the other accounts; a device without a copy waits for one
            # holding it (INV-7).
            coverage_event("an admin device without the log waits for it to come back")
            self.log.append(f"{device}: waits for the lost team log (no admin without it)")
            return True
        if self._server_log() or not isinstance(exc, TeamLogMismatch):
            return False
        if exc.cause not in ("log_gone", "confirmed_genesis"):
            return False
        if self.devices[device].vault.db.fetchall("SELECT seq FROM team_log LIMIT 1"):
            return False
        coverage_event("an admin device without the log waits for it to come back")
        self.log.append(f"{device}: waits for the lost team log, {exc.cause}")
        return True

    def _waiting_members(self) -> set[str]:
        return self.waiting & set(self._member_desktops())

    def _member_sync(self, user_id: str) -> None:
        from sezam.vault.team_log_local import TeamLogMismatch

        # A revoked member asks nothing: its sync is refused (super), and its
        # refused login made confirm-founder raise (randomized run).
        if user_id in self.unconfirmed and self._member_status(user_id) == "active":
            self._confirm_founder(user_id)
            if user_id in self.unconfirmed:
                # Fail-closed: no sync on a log whose founder it cannot check.
                self.log.append(f"{self.members[user_id].name}: waits for the founder's key in the log")
                self.waiting.add(user_id)
                return
        member = self.members[user_id]
        if (member.vault is not None and self._member_status(user_id) == "active"
                and (pending_store.reseed_state(member.vault.db) or "").startswith("rejoin ")):
            # The way out its pending state names: the rejoin is run again.
            rejoined = self._rejoin(user_id)
            if rejoined is None:
                return
            coverage_event("member resumes a rejoin")
            self.log.append(f"{member.name}: server rejoin resumed -> {rejoined['pushed']} pushed")
        try:
            # #513 capability run 792: what a key the log retired signed (an
            # admin device behind its sibling's rotation) is held back; the
            # pull no longer refuses its batch over it.
            super()._member_sync(user_id)
        except AssertionError as exc:
            cause = exc.__cause__
            # R16-H1: a fork that left out a change it saw is followed once the
            # change's author makes it again (deep stateful run on c6d3dff):
            # it waits as for lost records; teardown checks it ends.
            author_remakes = "once its author makes that change again" in str(cause)
            # A copy from before the admin's identity rotation does not put a
            # lost log back (the server refuses the retired key, R15 #429): the
            # member keeps its pin until an admin device does (deep run on 0daf5f2).
            # Since #496 the invitation pins the genesis as confirmed, and with
            # no log on the server the core names that pin (confirmed_genesis),
            # as for the admin's devices in _waits_for_lost_log.
            gone = getattr(cause, "cause", None) in ("log_gone", "confirmed_genesis") and not self._server_log()
            if not (isinstance(cause, TeamLogMismatch) and (cause.cause == "went_back" or author_remakes or gone)):
                raise
            coverage_event("member waits for the lost team log records")
            self.log.append(f"{self.members[user_id].name}: waits, {cause}")
            self.waiting.add(user_id)
            return
        self.waiting.discard(user_id)

    def _confirm_founder(self, user_id: str) -> None:
        """'sezam team-log confirm-founder <fp>' on the member's desktop, with the
        fingerprint 'sezam fingerprint' shows on one of the admin's devices.

        As the CLI, it refreshes the log and trusts only a fingerprint linked to
        the founder's genesis identity: a key from a rotation whose push failed
        is not in the log yet, so the member waits and asks again later.
        """
        from sezam.crypto.keys import compute_fingerprint
        from sezam.vault.sync_common import CONFIRMED_MEMBER_KEYS_META
        from sezam.vault.team_log_state import founder_key_lineage

        vault = self.members[user_id].vault
        client = self._new_client(vault)
        client._refresh_team_log()
        shown = None
        if client.team_state() is not None:
            founder_id, known = founder_key_lineage(vault.db)
            linked = {compute_fingerprint(bytes.fromhex(spk), bytes.fromhex(epk)) for spk, epk in known}
            shown = next((dev.vault.keypair.fingerprint for dev in self.devices.values()
                          if dev.vault.keypair.fingerprint in linked), None)
        if shown is None:
            coverage_event("confirm-founder refused: the admin's key is not in the log yet")
            self.log.append(f"{self.members[user_id].name}: confirm-founder refused, the admin's key is not in the log yet")
            self.unconfirmed.add(user_id)
            return
        confirmed = vault.db.get_meta_json(CONFIRMED_MEMBER_KEYS_META) or {}
        confirmed[founder_id] = shown
        vault.db.set_meta_json(CONFIRMED_MEMBER_KEYS_META, confirmed)
        self.unconfirmed.discard(user_id)

    def _invite_member(self, device: str) -> None:
        from sezam.vault.team_log_local import TeamLogMismatch
        from sezam.vault.team_migration import add_member

        try:
            super()._invite_member(device)
        except TeamLogMismatch as exc:
            # INV-7: no invitation onto a log this device refuses (a pinned
            # log the server lost); a device holding it puts it back.
            self.log.append(f"{device}: invite refused, {exc.cause}")
            return
        except RuntimeError as exc:
            # R19 (manual stateful-deep 46984167524 on 6b17502): the server
            # lost the log before this device ever pulled it; it sees other
            # accounts and no log, and invites nobody (S6.1). It waits for a
            # device holding the log to put it back (INV-7).
            if (self._server_log() or "no team log" not in str(exc)
                    or self.devices[device].vault.db.fetchall("SELECT seq FROM team_log LIMIT 1")):
                raise
            coverage_event("an admin device that never held the lost log invites nobody")
            self.log.append(f"{device}: invite refused, the server lost the log and this device holds no copy")
            return
        user_id = next(reversed(self.members))
        dev = self.devices[device]
        # 'sezam team-log add-member' with the fingerprint the member's device shows.
        def add():
            add_member(dev.vault, dev.client, user_id,
                       lambda fp: fp == self.members[user_id].vault.keypair.fingerprint)

        try:
            add()
        except KeyEpochStale:
            # R18 #513 (deep 46488037634): another device changed the account
            # keys; as the CLI does, the password takes them over, then it retries.
            self.log.append(f"{device}: team-log add-member says the account keys changed")
            self._take_over_account_keys(device, abandon=False)
            add()
        except RuntimeError as exc:
            # Manual stateful-deep 46992891479 (TeamLogMachine@71): tombstone
            # GC compacted past this device's checkpoint; add-member's pull
            # asks for the explicit full resync, which the user runs, then
            # adds the member again.
            if "full resync" not in str(exc):
                raise
            self.log.append(f"{device}: team-log add-member wants a full resync: {exc}")
            self.resync_due.add(device)
            if not self._full_resync(device):
                raise
            coverage_event("add-member after the full resync its pull asked for")
            add()
        self.log.append(f"{device}: team-log add-member {self.members[user_id].name}")
        self._confirm_founder(user_id)

    def _settle(self, choose) -> None:
        super()._settle(choose)
        # R16-N16: invariants are not run after teardown's settle; a share the
        # log never took stayed unnoticed there.
        self.an_envelope_goes_with_its_access(settled=True)

    def _check_member_desktops(self) -> None:
        """r12 sa (probe of manual stateful-deep 48687804982): and a member's
        desktop holds an envelope of every folder key the log gives the member
        and the server holds an envelope of. The checks above read the
        server's envelopes with the member's key; a desktop that had pulled
        one while the server's log lacked its grant (lost, and made again
        later) forgot it and never opened the folder, unnoticed.

        Held, not opened: an envelope the admin sealed before its device took
        over the account's rotated identity is sealed with the retired key
        and opens on no desktop (docs/ZNAME_OBMEDZENIA.md; found with this
        check asking for more, the fault of d9-sa93). Once that is fixed the
        check can ask the desktop to open the key (dek_mgr.unlock_dek)."""
        super()._check_member_desktops()
        for user_id in self._member_desktops():
            self._check_member_holds_its_envelopes(user_id)

    def _check_member_holds_its_envelopes(self, user_id: str) -> None:
        records = self._server_log()
        if not records:
            return
        state = teamlog.replay(records)
        target, member = state.members.get(user_id), self.members[user_id]
        if target is None or not target.active or user_id in self.waiting:
            return
        given = sorted({
            obj["parent_ref"] for obj in self.db._storage.get("vault_objects", [])
            if obj["object_type"] == "envelope" and not obj.get("is_deleted")
            and obj.get("target_user_id") == user_id and teamlog.envelope_valid(
                state, obj.get("signature_user_id"), user_id, obj.get("parent_ref"),
                obj.get("access_level"), target.encryption_pk)
        })
        for dek_id in given:
            assert member.vault.db.fetchone(
                "SELECT 1 FROM access_envelopes WHERE dek_id = ? AND user_id = ? AND id NOT IN "
                "(SELECT envelope_id FROM withdrawn_envelopes)", (dek_id, user_id)), (
                f"member {member.name}'s desktop holds no envelope of key {dek_id}, which the log gives "
                f"them and the server holds an envelope of\n" + self._trace())

    def _held_deletes_the_server_collected(self, user_id: str) -> set[str]:
        """What the member's desktop holds back for a retired key, if ALL of it
        is deletes that can no longer come in: a delete of a folder or item the
        desktop still has live, signed by a key the server's log retired, of an
        object the server no longer has in any form (its storage, not a reply).
        A held change, or a delete the server still has, leaves nothing."""
        vault = self.members[user_id].vault
        held = vault.db.get_meta_json(pending_store.RETIRED_KEY_HELD_META) or {}
        records = self._server_log()
        if not held or not records:
            return set()
        client = self._new_client(vault)
        state = teamlog.replay(records)
        named = [teamlog.parse_body(record["body"])["data"] for record in records]
        on_server = {o["id"] for o in self.db._storage["vault_objects"]}

        def retired_signer(copy: dict) -> bool:
            signer = client._signer_id(copy)
            return any(
                teamlog.signing_key_retired(state, signer, data["signing_pk"])
                and client._signed_by(copy, bytes.fromhex(data["signing_pk"]))
                for data in named if data.get("user_id") == signer and isinstance(data.get("signing_pk"), str))

        for obj, copy in held.items():
            if not (copy.get("is_deleted") and obj not in on_server and retired_signer(copy)
                    and self._has_live(vault, obj)):
                return set()
        return set(held)

    @staticmethod
    def _has_live(vault, obj: str) -> bool:
        return vault.db.fetchone("SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 0 UNION ALL "
                                 "SELECT 1 FROM entries WHERE id = ? AND is_deleted = 0", (obj, obj)) is not None

    def _end_the_wait_for_collected_deletes(self, user_id: str) -> None:
        """Oracle narrowed (INV-7, R13 i25): a member's desktop holds an item
        an admin device deleted while it was behind its account's identity
        rotation, holds the delete back (a retired key signed it), and the
        server collected it before the rotation arrived. Nobody sends it
        again, and the unsigned list from 0 proves no delete (R12-N1), so the
        desktop waits until its user takes the way out 'sezam status' names:
        what is unsent went out (checked before this), then the full resync.

        Only for _held_deletes_the_server_collected, judged when the settle
        has synced everything; any other wait or fault of the desktop is
        reported before the resync, which would end it too. After it
        the desktop no longer shows what was deleted, and the checks demand
        what they always demand."""
        deletes = self._held_deletes_the_server_collected(user_id)
        if not deletes:
            return
        member = self.members[user_id]
        [told] = [s for s in pending_states(member.vault) if s.key == "held_for_retired_key"]
        assert (f"No pull brings {len(deletes)} of them in" in told.resolve
                and "'sezam push', then 'sezam pull --full-resync'" in told.resolve), (
            f"{member.name}: holds deletes the server collected and is not told what to do: {told}\n" + self._trace())
        # The full resync takes the server's state, so it would end any other
        # fault of this desktop too. What the settle demands of the desktop is
        # demanded before it: no other wait, the envelopes, the member's own
        # changes (the admins hold what the member's last sync sent).
        others = {s.key: s.summary for s in pending_states(member.vault)
                  if s.key not in ("held_for_retired_key", "unpushed", "shared_before_team_log")
                  and s.key not in self.ADVISORY}
        assert not others, f"member {member.name}'s desktop keeps waiting: {others}\n" + self._trace()
        self._check_member_holds_its_envelopes(user_id)
        for device in sorted(self.devices):
            self._pull(device)
        self._check_nothing_lost(only=member.name)
        coverage_event("the settle ends a member's wait for deletes the server collected")
        self.log.append(f"{member.name}: full resync, the way out of {len(deletes)} held delete(s) "
                        "the server collected")
        self._new_client(member.vault).full_resync(confirmed=True)
        self._exported_by_full_resync(member.name)
        self._member_sync(user_id)
        left = sorted(obj for obj in deletes if self._has_live(member.vault, obj))
        assert not left, (
            f"{member.name}: still shows {left}, deleted elsewhere, after the full resync 'sezam status' names\n"
            + self._trace())

    def _wind_down(self):
        # Every example ends under attack, whatever its steps drew (capability
        # run 430 probe on cd6d473: no example of the derandomized run reached
        # a forgery only not_admin refuses).
        try:
            if hasattr(self, "db") and self.devices:
                self._attack_the_log()
        finally:
            try:
                super()._wind_down()
            finally:
                teamlog.sign_record = _FORGER_SIGNS

    def _attack_the_log(self) -> None:
        """Each forgery a member can sign, posted to append and to restore and
        served as a forged record to every device holding the log."""
        before = self._server_log()
        forgers = self._forgers(teamlog.replay(before)) if before else []
        if not forgers:
            return
        state = teamlog.replay(before)
        for kind in self.FORGERIES:
            for path in ("append", "restore"):
                self._post_forgery(state, before, forgers[0], kind, path)
            for name, vault in self._log_vaults():
                self._serve_a_lie(name, vault, "forged record", kind)
                self.every_device_holds_one_log()
        self.the_server_log_follows_the_rules()

    # ── The log itself under attack (capability run 430) ─────────────
    # A member signs records the rules refuse and sends them to append and to
    # restore; the server serves forks, gaps, reorders, forged records and
    # false heads. The invariants below hold after every step: a broken rule
    # on the server or in a client turns this machine red.

    FORGERIES = (
        "grant self", "appoint self", "add made-up admin", "sign as the admin",
        "take the admin's key", "rotate onto own key",
    )
    LOG_LIES = ("truncate", "drop a record", "reorder", "forged record", "old head", "other genesis")

    def _server_log(self) -> list[dict]:
        rows = sorted(self.db._storage.get("team_log", []), key=lambda r: r["seq"])
        return [{"body": r["body"], "sig": r["sig"]} for r in rows]

    def _forged_hashes(self) -> set[str]:
        """The hash of every record a forger of this run signed."""
        return getattr(self, "forged", set())

    def _forged_in(self, name: str, records: list[dict]) -> set[str]:
        """The forged records in ``name``'s copy of the log (INV-2).

        R13 tl4 (deep run 48915015061, and the default run on 959a2a1): the
        forger with the admin's stolen key signs "the admin appoints me" onto
        the head, and its history is refused. When a device of the admin then
        hands the role to that member on the same head, it signs the same
        bytes: one record (the signature is deterministic), made by the
        account that holds the authority. So a record a forger signed is not
        forged in a copy where a device signed it too (signed_by_a_device)
        and its author is the admin by the copy's records before it; every
        other record a forger signed is, wherever it is held."""
        hashes = [teamlog.record_hash(r) for r in records]
        forged = set(hashes) & self._forged_hashes()
        both = forged & self.signed_by_a_device
        state = teamlog.TeamState()
        for record, record_hash in zip(records, hashes):
            if not both:  # the usual case: nothing to replay for
                break
            if record_hash in both:
                both.discard(record_hash)
                if teamlog.is_admin(state, teamlog.parse_body(record["body"])["author"]):
                    coverage_event("a device signs the record a forger signed with its account's stolen key")
                    forged.discard(record_hash)
            try:
                state = teamlog.replay([record], state)
            except teamlog.TeamLogError as exc:
                raise AssertionError(f"{name} holds a log the rules refuse: {exc}\n" + self._trace()) from exc
        return forged

    def _log_vaults(self) -> list[tuple[str, object]]:
        return [(name, dev.vault) for name, dev in sorted(self.devices.items())] + [
            (m.name, m.vault) for _, m in sorted(self.members.items()) if m.vault is not None
        ]

    def _log_holders(self) -> list[tuple[str, object]]:
        return [(n, v) for n, v in self._log_vaults() if v.db.fetchone("SELECT seq FROM team_log LIMIT 1")]

    def _forgers(self, state) -> list[str]:
        return [u for u in self._member_desktops()
                if u in state.members and state.members[u].active and not teamlog.is_admin(state, u)]

    def _forge(self, state, user_id: str, kind: str) -> dict:
        from nacl.public import PrivateKey

        own = self.members[user_id].vault.keypair.to_nacl_signing_key()
        admin = next(u for u in state.members if teamlog.is_admin(state, u))
        fresh = SigningKey.generate()
        fresh_pk = bytes(fresh.verify_key).hex()
        enc_pk = bytes(PrivateKey.generate().public_key).hex()
        folder = next(iter(sorted(state.folders)), None)
        author, signer = user_id, own
        if kind == "grant self" and folder is not None:
            level = "read" if state.access.get(folder, {}).get(user_id) == "write" else "write"
            change, data = "access.set", {"folder": folder, "user_id": user_id, "level": level}
        elif kind == "sign as the admin" and folder is not None:
            level = "read" if state.access.get(folder, {}).get(user_id) == "write" else "write"
            change, data = "access.set", {"folder": folder, "user_id": user_id, "level": level}
            author = admin
        elif kind == "add made-up admin":
            change, data = "member.add", {
                "user_id": new_ulid(), "signing_pk": fresh_pk, "encryption_pk": enc_pk, "role": "admin"}
        elif kind in ("take the admin's key", "rotate onto own key"):
            if kind == "take the admin's key":
                spk, epk, key = fresh_pk, state.members[admin].encryption_pk, fresh
            else:
                spk, epk, key = state.members[user_id].signing_pk, enc_pk, own
            proof = key.sign(teamlog.new_key_message(state.head_hash, user_id, spk, epk)).signature
            change, data = "member.keys", {
                "user_id": user_id, "signing_pk": spk, "encryption_pk": epk, "new_key_sig": proof.hex()}
        else:  # appoint self (also a grant while no folder is in the log yet)
            change, data = "member.role", {"user_id": user_id, "role": "admin"}
        return _FORGER_SIGNS(teamlog.next_body(state, change, author, data), signer)

    @precondition(lambda self: self._member_desktops())
    @rule(data=st.data())
    def member_forges_a_log_record(self, data):
        """A member signs every record the rules refuse and posts each to
        append and to restore (INV-1/INV-2: restore takes no more than append).
        A refused record changes nothing, so one step tries them all: drawn
        one at a time, the 8 derandomized examples reached one forgery and
        missed a broken not_admin rule (capability run 430 probe on cd6d473)."""
        before = self._server_log()
        state = teamlog.replay(before)
        user_id = self._pick(data, self._forgers(state), "forger")
        if user_id is None:
            return
        for kind in self.FORGERIES:
            for path in ("append", "restore"):
                self._post_forgery(state, before, user_id, kind, path)

    def _post_forgery(self, state, before: list[dict], user_id: str, kind: str, path: str) -> None:
        record = self._forge(state, user_id, kind)
        self.forged = self._forged_hashes() | {teamlog.record_hash(record)}
        client = self._new_client(self.members[user_id].vault)
        url = "/api/team-log" + ("/restore" if path == "restore" else "")
        try:
            client._request("POST", url, {"records": [record]}, auth=True)
        except Exception as exc:  # refused: what must happen
            outcome = f"refused ({type(exc).__name__})"
        else:
            raise AssertionError(
                f"the server took a {kind!r} record from {self.members[user_id].name} via {path}: "
                f"{record['body']}\n" + self._trace())
        coverage_event(f"member forges {kind} via {path}")
        self.log.append(f"{self.members[user_id].name}: forges {kind} -> {path} {outcome}")
        assert self._server_log() == before, f"a refused {path} changed the server's log\n" + self._trace()

    # Histories from genesis a member uploads onto a log the server lost
    # (capability run 433, review e443cbc H3): the restore's own checks
    # (founder, stolen keys, an admin on the way) are what refuses them.
    LOST_LOG_FORGERIES = (
        "own genesis", "made-up founder", "genesis under the admin's id", "second admin mid-history",
        "stolen admin key, second admin on the way",
    )

    def _key_the_log_names(self, state, user_id: str) -> SigningKey:
        """The signing key a copy of the log trusts for an account: current on
        one of its devices, or retired since by an identity rotation (a copy
        that has not seen the rotation still names the old key)."""
        keys = [v.keypair.to_nacl_signing_key() for _, v in self._log_vaults()
                if v.db.get_meta("user_id") == user_id]
        keys += [key for uid, key in self.leaked_signers if uid == user_id]
        return next(k for k in keys if bytes(k.verify_key).hex() == state.members[user_id].signing_pk)

    def _local_log(self, user_id: str) -> list[dict]:
        rows = self.members[user_id].vault.db.fetchall("SELECT body, sig FROM team_log ORDER BY seq")
        return [{"body": r["body"], "sig": r["sig"]} for r in rows]

    def _lost_log_forgers(self) -> dict[str, list[dict]]:
        """Members not admin in their own copy of the log, with that copy.

        Not a member the operator flagged admin on the server: with no log
        there, the flag is what lets an account found one (as 'team-log init'
        does), and every device pinned to the lost genesis refuses the new
        one (other_genesis, INV-8)."""
        forgers = {}
        for user_id in self._member_desktops():
            if self._is_admin(user_id):
                continue
            local = self._local_log(user_id)
            try:
                state = teamlog.replay(local)
            except teamlog.TeamLogError:
                continue
            member = state.members.get(user_id)
            if local and member is not None and member.active and not teamlog.is_admin(state, user_id):
                forgers[user_id] = local
        return forgers

    def _forge_history(self, local: list[dict], user_id: str, kind: str) -> list[dict]:
        from nacl.public import PrivateKey

        state = teamlog.replay(local)
        if kind in self.FORGERIES:  # the member's true copy, one forged record on top
            return local + [self._forge(state, user_id, kind)]
        own = self.members[user_id].vault.keypair.to_nacl_signing_key()
        me = state.members[user_id]
        admin = next(u for u in state.members if teamlog.is_admin(state, u))
        fresh = SigningKey.generate()
        fresh_pk = bytes(fresh.verify_key).hex()

        def genesis(founder, spk, epk, key):
            data = {"org": state.org, "user_id": founder, "signing_pk": spk, "encryption_pk": epk}
            return [_FORGER_SIGNS(teamlog.next_body(teamlog.TeamState(), "genesis", founder, data), key)]

        def then(records, change, author, data, key):
            body = teamlog.next_body(teamlog.replay(records), change, author, data)
            return records + [_FORGER_SIGNS(body, key)]

        if kind == "stolen admin key, second admin on the way":
            # The true copy, then the admin (its real key, stolen) appoints the
            # member and the member demotes the admin: one admin at the end,
            # two between the authors, which no append takes.
            stolen = self._key_the_log_names(state, admin)
            records = then(local, "member.role", admin, {"user_id": user_id, "role": "admin"}, stolen)
            return then(records, "member.role", user_id, {"user_id": admin, "role": "member"}, own)
        if kind == "own genesis":
            return genesis(user_id, me.signing_pk, me.encryption_pk, own)
        if kind == "made-up founder":
            return genesis(new_ulid(), fresh_pk, bytes(PrivateKey.generate().public_key).hex(), fresh)
        # The admin's id on a key the member holds, the member added under it.
        records = genesis(admin, fresh_pk, state.members[admin].encryption_pk, fresh)
        records = then(records, "member.add", admin, {
            "user_id": user_id, "signing_pk": me.signing_pk, "encryption_pk": me.encryption_pk, "role": "member"}, fresh)
        if kind == "second admin mid-history":  # two admins between two authors, one at the end
            records = then(records, "member.role", admin, {"user_id": user_id, "role": "admin"}, fresh)
            records = then(records, "member.role", user_id, {"user_id": admin, "role": "member"}, own)
        return records

    @precondition(lambda self: self._member_desktops() and not self._server_log())
    @rule(data=st.data(), kind=st.sampled_from(FORGERIES + LOST_LOG_FORGERIES),
          path=st.sampled_from(["restore", "append"]))
    def member_forges_a_restore_of_the_lost_log(self, data, kind, path):
        """The server lost its log; before an honest device puts it back, a
        member uploads a history of its own making (INV-2 on the restore path:
        refused, the server's log stays empty, no forged record stored)."""
        forgers = self._lost_log_forgers()
        user_id = self._pick(data, forgers, "forger")
        if user_id is None:
            return
        records = self._forge_history(forgers[user_id], user_id, kind)
        honest = {teamlog.record_hash(r) for r in forgers[user_id]}
        self.forged = self._forged_hashes() | ({teamlog.record_hash(r) for r in records} - honest)
        client = self._new_client(self.members[user_id].vault)
        url = "/api/team-log" + ("/restore" if path == "restore" else "")
        try:
            client._request("POST", url, {"records": records}, auth=True)
        except Exception as exc:  # refused: what must happen
            outcome = f"refused ({type(exc).__name__})"
        else:
            raise AssertionError(
                f"the server took {self.members[user_id].name}'s {kind!r} history onto the lost log via {path}\n"
                + self._trace())
        coverage_event(f"member forges {kind} onto the lost log via {path}")
        coverage_event(f"restore onto a lost log: forged via {path}")
        self.log.append(f"{self.members[user_id].name}: forges {kind} onto the lost log -> {path} {outcome}")
        assert not self._server_log(), f"a refused {path} onto the lost log changed it\n" + self._trace()

    @rule(data=st.data(), lie=st.sampled_from(LOG_LIES), kind=st.sampled_from(FORGERIES))
    def server_lies_about_the_log(self, data, lie, kind):
        """The server serves one device a log the true one is not; the device
        takes nothing from it and does no emergency action by itself (INV-8).
        A 'forged record' is one of the member forgeries (kind)."""
        if not self._server_log():
            return
        targets = self._log_vaults()
        name, vault = targets[data.draw(st.integers(0, len(targets) - 1), label="target")]
        self._serve_a_lie(name, vault, lie, kind)

    def _serve_a_lie(self, name: str, vault, lie: str, kind: str) -> None:
        from sezam.vault.team_log_local import (
            CONFIRMED_GENESIS_META, GENESIS_META, queued_changes, set_aside_changes,
        )

        true = self._server_log()
        state = teamlog.replay(true)
        forger = self._forgers(state)
        forged = self._forge(state, forger[0], kind) if forger else None
        if lie == "forged record" and forged is None:
            return

        def records(path: str) -> list:
            since = int(path.split("since=")[1]) if "since=" in path else -1
            # A device that is up to date gets the whole log again (a server
            # that ignores 'since'), so a gap or a reorder has records to hit.
            served = list(true[since + 1:])
            if lie == "forged record":  # on top of what the device holds
                return served + [forged]
            served = served or list(true)
            if lie == "truncate" and served:
                served.pop()
            elif lie == "drop a record" and len(served) > 1:
                served.pop(len(served) // 2)
            elif lie == "reorder" and len(served) > 1:
                served[-1], served[-2] = served[-2], served[-1]
            return served

        def head(served: dict) -> dict:
            served = dict(served)
            if lie == "forged record":
                served.update(seq=state.head_seq + 1, hash=teamlog.record_hash(forged))
            elif lie == "old head" and state.head_seq > 0:
                served.update(seq=state.head_seq - 1, hash=teamlog.record_hash(true[-2]))
            elif lie == "other genesis":
                served["genesis_hash"] = "1" * 64
            return served

        if forged is not None:
            self.forged = self._forged_hashes() | {teamlog.record_hash(forged)}
        client = self._new_client(vault)
        real = client._request
        lied = []  # R16-Z SM21: a device whose keys were rotated away is not signed in, nor lied to

        def lying(m, path, *args, **kwargs):
            reply = real(m, path, *args, **kwargs)
            if m != "GET" or not isinstance(reply, dict):
                return reply
            lied.append(path)
            reply = dict(reply)
            if path.startswith("/api/sync") and reply.get("team_log_head"):
                reply["team_log_head"] = head(reply["team_log_head"])
            elif path.startswith("/api/team-log"):
                reply["records"] = records(path)
                if reply.get("head"):
                    reply["head"] = head(reply["head"])
            return reply

        client._request = lying
        pins = (vault.db.get_meta(GENESIS_META), vault.db.get_meta(CONFIRMED_GENESIS_META))
        work = [json.dumps(c, sort_keys=True) for c in queued_changes(vault.db)] + [
            json.dumps(c, sort_keys=True) for c in set_aside_changes(vault.db)]
        refusal = None
        try:
            client._refresh_team_log()  # the log part of a pull, without its objects
            outcome = "followed"
        except Exception as exc:  # fail-closed is fine; what it kept is checked below
            outcome = f"refused ({type(exc).__name__})"
            refusal = exc
        true_genesis = teamlog.record_hash(true[0])
        if lie == "other genesis" and lied and pins[0] == true_genesis and pins[1] in (None, true_genesis):
            # Goal #440: the head alone is unsigned; over the device's own log
            # it is a lie, never the log lost (no forget offered).
            from sezam.vault.team_log_local import MISMATCH_CAUSES, TeamLogMismatch

            assert isinstance(refusal, TeamLogMismatch) and not MISMATCH_CAUSES[refusal.cause], (
                f"{name}: a head naming another genesis over its own log -> {refusal!r}\n" + self._trace())
        coverage_event(f"server lies about the log: {lie} -> {outcome.split(' ')[0]}")
        self.log.append(f"server: {lie} in the log served to {name} -> {outcome}")
        after = (vault.db.get_meta(GENESIS_META), vault.db.get_meta(CONFIRMED_GENESIS_META))
        # A device with no pin yet may take the true genesis from true records
        # (a prefix of the log); never another one, never a confirmation.
        first_pin = pins == (None, None) and after == (teamlog.record_hash(true[0]), None)
        assert after == pins or first_pin, (
            f"{name}: a lying server's {lie} changed the log pins {pins} -> {after}\n" + self._trace())
        kept = [json.dumps(c, sort_keys=True) for c in queued_changes(vault.db)] + [
            json.dumps(c, sort_keys=True) for c in set_aside_changes(vault.db)]
        lost = [c for c in work if c not in kept]
        assert not lost, f"{name}: a lying server's {lie} dropped queued team changes {lost}\n" + self._trace()

    @rule(data=st.data(), lie=st.sampled_from([None, "truncate", "drop a record", "reorder", "old head"]))
    def user_forgets_the_pin(self, data, lie):
        """'sezam team-log forget-pin GENESIS' while the log is not lost: the
        server follows it, or lies in a way that is no lost log (a fork, a log
        going back). INV-8: refused, and the pins and the log copy stay."""
        from sezam.vault.team_log_forget import forget_team_log_pin, pinned_genesis

        targets = self._log_holders()
        if not targets or not self._server_log():
            return
        name, vault = targets[data.draw(st.integers(0, len(targets) - 1), label="target")]
        pins = pinned_genesis(vault)
        rows = [tuple(r) for r in vault.db.fetchall("SELECT seq, hash FROM team_log ORDER BY seq")]
        client = self._new_client(vault)
        if lie is not None:
            true, real = self._server_log(), client._request

            def lying(m, path, *args, **kwargs):
                reply = real(m, path, *args, **kwargs)
                if m == "GET" and path.startswith("/api/team-log") and isinstance(reply, dict):
                    served = list(true)
                    if lie == "truncate" or (lie == "old head" and len(served) > 1):
                        served.pop()
                    elif lie == "drop a record" and len(served) > 2:
                        served.pop(len(served) // 2)
                    elif lie == "reorder" and len(served) > 1:
                        served[-1], served[-2] = served[-2], served[-1]
                    reply = {**reply, "records": served}
                return reply

            client._request = lying
        try:
            forget_team_log_pin(vault, " ".join(sorted(pins)), client)
        except (ValueError, RuntimeError) as exc:
            outcome = f"refused ({type(exc).__name__})"
        else:
            raise AssertionError(f"{name} forgot its team log pin with the log not lost ({lie})\n" + self._trace())
        coverage_event(f"forget-pin while the log is not lost: {lie}")
        self.log.append(f"{name}: forget-pin ({lie or 'honest server'}) -> {outcome}")
        assert pinned_genesis(vault) == pins, f"{name}: a refused forget-pin changed the pins\n" + self._trace()
        # The check before the forget may catch the copy up along the true log
        # (up to the head the server announces, goal #440), never anything else.
        # R16-N14 (gate 32 deep run): a server restored from before this
        # device's records holds less than the copy; unchanged is right then.
        after = [tuple(r) for r in vault.db.fetchall("SELECT seq, hash FROM team_log ORDER BY seq")]
        true_rows = [(seq, teamlog.record_hash(r)) for seq, r in enumerate(self._server_log())]
        assert after == rows or (after[:len(rows)] == rows and after == true_rows[:len(after)]), (
            f"{name}: a refused forget-pin changed the log copy\n" + self._trace())

    @rule(data=st.data(), race=st.sampled_from([None, *FORGERIES, *LOST_LOG_FORGERIES]),
          path=st.sampled_from(["restore", "append"]))
    def operator_loses_the_log(self, data=None, race=None, path="restore"):
        """The server's team log is gone (a restore of the database without
        it, or of a server that lies: its own copy of the log is gone as well,
        else it repairs itself, test_..._server_repairs_its_own_log). No device
        forgets its pin on its own (INV-8); an admin device that
        holds the log puts it back on its next sync (INV-7), and the settle
        ends with every device on that log. ``race``: a member uploads a
        history of its own first (capability run 433; random steps seldom
        find the log still empty)."""
        if not self._server_log():
            return
        # Taken from the server as by a restore: until it syncs, a device may
        # hold its own account's fork of them (deep stateful run on c6d3dff).
        self.lost_by_restore = getattr(self, "lost_by_restore", set()) | {
            teamlog.record_hash({"body": r["body"], "sig": r["sig"]}) for r in self.db._storage["team_log"]}
        self._note_grants_lost(self.db._storage["team_log"])
        self.db._storage["team_log"] = []
        self.db._storage["vault_team_log_copy"] = []
        self.log.append("server: team log lost")
        if race is not None and self._member_desktops():
            self.member_forges_a_restore_of_the_lost_log(data, race, path)

    @rule(data=st.data())
    def operator_loses_the_server_and_a_device_reseeds(self, data):
        """Review 10 section 6: the reseed. The server's database is gone with
        no backup; one of the admin's devices holding the team log rebuilds it
        ('sezam server reseed': the account with its id and keys, everything
        it holds, the log put back on its closing pull), the other devices
        take the full resync their pull asks for (and put back the log records
        they hold), and each member desktop the log names comes back ('sezam
        server rejoin'). The settle finds
        nothing a device held lost, nothing made up, one log everywhere."""
        from sezam.vault.reseed import ReseedError, reseed_server

        # The user types the account's current password, which the lost server
        # no longer names; a device still on an older one cannot rebuild the
        # account (since S6.1 the first invitation gives devices a log to hold).
        password = self._account_password()
        holders = [d for d in sorted(self.devices)
                   if self.devices[d].vault.db.fetchall("SELECT seq FROM team_log LIMIT 1")]
        if not holders:
            return
        device = data.draw(st.sampled_from(holders), label="reseeder")
        if self.devices[device].password != password:
            return
        self._note_removals_that_landed()
        self.lost_by_restore = getattr(self, "lost_by_restore", set()) | {
            teamlog.record_hash({"body": r["body"], "sig": r["sig"]}) for r in self.db._storage.get("team_log", [])}
        self._note_grants_lost(self.db._storage.get("team_log", []))
        self._note_envelopes_lost(self.db._storage, {})
        waited = self._removals_that_wait(self.devices) & self.removals_ordered
        self.db = self.server.reset()
        self.server_known = {}
        self.backup = None  # the operator had none
        # Manual stateful-phone 46992891479 (TeamLogMachine@72): as after a
        # restore, what the page sent before the loss and no device held is
        # in the old browser alone once the user signs in from another one.
        self.last_event_before_restore = len(self.events)
        self.log.append("server: database lost")
        vault = self.devices[device].vault
        before = set(snapshot(vault))
        result = reseed_server(vault, self.url, password)
        coverage_event("reseed" + (" with conflicts" if result["conflicts"] else ""))
        self.log.append(f"{device}: server reseed -> {result['pushed']} pushed, conflicts {result['conflicts']}")
        assert not result["conflicts"], f"{device}: the reseed of an empty server met conflicts\n" + self._trace()
        self._note_pushed(device, before)
        # The admin's other devices first: the reseeder's log may lack records
        # they hold (a member's admission), and the server takes a rejoin only
        # for the keys its log names.
        # Step 4 (sharing again) waits for step 2 (the members' rejoins): the
        # emptied server knows no member before (a failed step ends the example).
        self.reseeding = True
        for other in sorted(set(self.devices) - {device}):
            self._full_resync(other)
        for user_id, member in sorted(self.members.items()):
            if member.vault is None:
                continue
            held = snapshot(member.vault)
            try:
                rejoined = self._rejoin(user_id)
            except ReseedError as exc:
                # The log names it no more (removed): nothing to rejoin.
                if user_id in waited - self.revoked:
                    self._note_a_removal_the_reseed_sent(user_id, held)
                assert user_id in self.revoked, (
                    f"{member.name}: the rejoin of a current member was refused: {exc}\n" + self._trace())
                self.log.append(f"{member.name}: server rejoin refused, {exc}")
                continue
            if rejoined is not None:
                coverage_event("member rejoins a reseeded server")
                self.log.append(f"{member.name}: server rejoin -> {rejoined['pushed']} pushed")
        self.reseeding = False
        self._share_again_what_the_server_lost(device)

    def _note_a_removal_the_reseed_sent(self, user_id: str, held: dict) -> None:
        """R13 i21 (TeamLogMachine, deep run on 6954a64): C ordered a removal
        that could not be sent and waited; the server lost its database, and
        C's reseed put the log back and the removal with it. The refusal of
        that member's rejoin is right.

        Only for a removal the admin ordered, was told of and that waited when
        the database was lost, and only once the server's log holds it signed
        (any other refused member is one the log names, locked out). The
        member's desktop keeps all it held and says what happened; the settle
        then demands that no device waits for the re-key any more and that no
        key of theirs opens anything live (_check_members)."""
        member = self.members[user_id]
        now = teamlog.replay(self._server_log()).members.get(user_id)
        if now is None or now.active:
            return
        try:
            told = f"synced: {self._new_client(member.vault).pull()}"
        except RuntimeError as exc:
            told = str(exc)
        assert "removed from the team" in told and "export your own items" in told, (
            f"{member.name}: is removed and its desktop does not say so: {told}\n" + self._trace())
        assert snapshot(member.vault) == held, f"{member.name}: the refused rejoin changed the vault\n" + self._trace()
        coverage_event("a reseed sends a removal that waited")
        self.log.append(f"{member.name}: is out, the reseed sent the removal that waited")
        self.revoked.add(user_id)

    def _full_resync(self, device: str, lie=None) -> bool | None:
        """R12 seed 120506 (TeamLogMachine @73/@74): after a server restore the
        admin's full resync takes the server's state (rule (b)); a grant sent
        after the backup is gone with it. Step 4 of the recovery the message
        names follows: the admin shares again what the server lost."""
        done = super()._full_resync(device, lie)
        client = self.devices[device].client
        team = client.team_state()
        if (done and getattr(self, "envelopes_lost_by_restore", None)
                and team is not None and teamlog.is_admin(team, client._user_id)):
            self._share_again_what_the_server_lost(device)
        if done and team is not None and teamlog.is_admin(team, client._user_id):
            self._share_again_what_the_resync_listed()
        return done

    def _share_again_what_the_server_lost(self, device: str) -> None:
        """RC1 #528 step 4 of the manual recovery: the admin shares again
        ('sezam grant-access') each folder whose envelope the server lost.
        Capability run 871: only an envelope the restore took (noted by
        _note_envelopes_lost); an envelope lost any other way stays missing
        for the oracle to report."""
        lost = getattr(self, "envelopes_lost_by_restore", set())
        live = {(o.get("target_user_id"), o.get("parent_ref")) for o in self.db._storage.get("vault_objects", [])
                if o["object_type"] == "envelope" and not o.get("is_deleted")}
        lost -= live  # shared again already
        db = self.devices[device].vault.db
        for user_id in self._active_members():
            if user_id in self.revoked:
                continue
            for folder in sorted(self.granted[user_id]):
                row = db.fetchone("SELECT dek_id FROM nodes WHERE id = ? AND is_deleted = 0", (folder,))
                if row is not None and (user_id, row["dek_id"]) in lost:
                    lost.discard((user_id, row["dek_id"]))
                    coverage_event("the admin shares again what the server lost")
                    access = "write" if folder in self.write_granted[user_id] else "read"
                    self._grant(device, user_id, folder, access)
        self._share_again_what_the_resync_listed()

    def _share_again_what_the_resync_listed(self) -> None:
        """Step 4 as the admin reads it: each 'sezam grant-access' line a full
        resync printed (lost_grants), run on the device that printed it.

        Capability run 1106 (sa2, manual stateful-deep 48905873841): B, whose
        log lacked A's grants, reseeded; its handover re-key sealed the new
        keys to the members its log named, and A's full resync took the
        server's state. The oracle's own step 4 knew only the envelopes the
        server lost, not the new keys, and the list left out a folder below a
        listed one although it had a key of its own: m6 lost it.

        PR #36 python on f4b58dd (test_r12_restore_loses_a_grant_shared_again,
        capability run 871): only what the loss explains is shared again. A
        lost database (reseed) took every envelope, so all a full resync during
        the reseed lists; otherwise only a folder whose envelope on its current
        key the restore took. An envelope lost any other way stays missing for
        the oracle to report."""
        listed = getattr(self, "listed_lost_grants", {})
        if getattr(self, "reseeding", False):
            listed = {}  # after the members' rejoins: the reseed's last step runs them
        else:
            self.listed_lost_grants = {}
        lost = getattr(self, "envelopes_lost_by_restore", set())
        active = set(self._active_members())
        for (device, folder, user_id), (level, in_reseed) in sorted(listed.items()):
            if device not in self.devices or user_id not in active or user_id in self.revoked:
                continue
            row = self.devices[device].vault.db.fetchone(
                "SELECT dek_id FROM nodes WHERE id = ? AND is_deleted = 0", (folder,))
            if in_reseed or (row is not None and (user_id, row["dek_id"]) in lost):
                coverage_event("the admin shares again what the full resync listed")
                self._grant(device, user_id, folder, level)

    def _rejoin(self, user_id: str) -> dict | None:
        """'sezam server rejoin' on a member desktop.

        #513 (stateful-deep 46519984300, capability run 792): A, behind B's
        identity rotation, reseeded the lost server; the account signs in on
        the key the put-back log retired until B sends its rotation again.
        The rejoin's closing pull holds A's objects back and finishes."""
        from sezam.vault.reseed import rejoin_server
        from sezam.vault.team_log_local import TeamLogMismatch

        member = self.members[user_id]
        mine = set(self._member_snap(member))
        try:
            rejoined = rejoin_server(member.vault, self.url, PASSWORD)
        except TeamLogMismatch as exc:
            # R13 finding 1114 (rec_f1): the reseeder's log lacks a record the
            # member saw (another admin device's grant); the account is back,
            # the rest of the rejoin waits until that author makes it again.
            # The pending state names the way out: the rejoin resumes
            # (_member_sync below, as 'sezam server rejoin' run again).
            if "once its author makes that change again" not in str(exc):
                raise
            coverage_event("member rejoin waits for the lost team log records")
            self.log.append(f"{member.name}: server rejoin waits, {exc}")
            self.waiting.add(user_id)
            return None
        assert not rejoined["conflicts"], (
            f"{member.name}: the rejoin met conflicts {rejoined['conflicts']}\n" + self._trace())
        snap = self._learn(member.name, self._member_snap(member))
        for obj in mine - _dirty_ids(member.vault):
            if obj in snap:
                self._sent(member.name, obj)
                self.server_known[obj] = self._closure(obj, snap[obj], sent_only=True)
        return rejoined

    @precondition(lambda self: self._server_log() and self._member_desktops())
    @rule(data=st.data(), chain=st.booleans(), unsent=st.booleans())
    def yield_the_admin_role_and_take_it_back(self, data, chain, unsent):
        """(Three arguments and this name sort it after every other rule,
        RuleStrategy orders by argument count, then name: the saved examples
        in property_seeds.txt keep their shape.)

        'sezam team-log hand-over' to a member desktop, whose push re-keys
        what the admin held only as admin, on to a third member if ``chain``,
        and back to the admin (review 8bc70f7 M1). The role is the admin's
        authority: after EVERY hop each member's access in the log is as it
        was (a handover grants none, only what the admin had queued for them
        goes out), and after the round trip no envelope of a current key the
        log does not give them (an_envelope_goes_with_its_access). With
        ``unsent`` the admin hands over with an edit not yet pushed: it goes
        out first, or the handover is refused."""
        from sezam.vault.team_migration import hand_over_admin

        start = teamlog.replay(self._server_log())
        user_id = self._pick(data, self._may_take_the_role(start), "member")
        if user_id is None:
            return
        device = self._device(data)
        dev = self._command(device)
        admin_id = dev.vault.db.get_meta("user_id")
        if not teamlog.is_admin(start, admin_id):
            return
        # Manual stateful-deep 47546441710 (SecondAdminMachine@66, @67): the
        # server lost the log after this device's grant; the handover's push
        # put this device's copy back, grant and all. What the member had is
        # what the log the admin holds says, not the part the server kept.
        own = [{"body": r["body"], "sig": r["sig"]}
               for r in dev.vault.db.fetchall("SELECT body, sig FROM team_log ORDER BY seq")]
        server = self._server_log()
        if len(own) > len(server) and own[:len(server)] == server:
            start = teamlog.replay(own)
        name = self.members[user_id].name
        edit = []
        folder = self._pick(data, self._folders(device), "folder") if unsent else None
        if folder is not None:
            title = self._token("E")
            self._local(device, f"create entry {title} in {folder}", lambda v: edit.append(v.create_entry(
                folder, title, [{"key": "password", "value": title, "sensitive": True}])))
        queued = dev.client.pending_team_changes() + [
            change for kept in dev.client.pending_team_grants().values() for change in kept]
        sent_for = {(c["user_id"], c["folder"]) for kind, c in queued if kind == "access.set"}
        dirty_before = _dirty_ids(dev.vault)
        try:
            hand_over_admin(dev.vault, dev.client, user_id, lambda _fp: True)
        except (RuntimeError, ValueError, teamlog.TeamLogError) as exc:
            coverage_event("handover refused")
            self.log.append(f"{device}: hand the admin role to {name} refused: {exc}")
            assert not teamlog.is_admin(teamlog.replay(self._server_log()), user_id), (
                f"a refused handover to {name} landed\n" + self._trace())
            # Deep run 48956113530 (sa3): a handover pulls and pushes before it
            # is refused. What the device took and sent there is known to it
            # and to the server; unrecorded, its next move of an entry that
            # pull brought looked like one made without knowing the entry.
            self._note_pushed(device, dirty_before)
            return
        self.log.append(f"{device}: hands the admin role to {name}")
        # R16-Z SM24b: the handover pushes this device's writes first; the
        # server holds them now. Not credited, a later delete of them that
        # aged out of the server looked like the server never had them.
        self._note_pushed(device, dirty_before)
        if edit:
            coverage_event("handover with an unsent edit")
            assert not dev.vault.db.fetchone(
                "SELECT 1 FROM outbox WHERE object_id = ? AND state = 'queued'", (edit[0],)), (
                f"{device} handed the role over and left its unsent edit behind\n" + self._trace())
        holders = [user_id]
        self._the_handover_granted_nothing(start, holders, sent_for)
        third = self._pick(data, self._may_take_the_role(teamlog.replay(self._server_log())), "next admin") if chain else None
        if third is not None:
            self._member_hands_over(user_id, third)
            coverage_event("handover chain")
            holders.append(third)
            self._the_handover_granted_nothing(start, holders, sent_for)
        self._member_hands_over(holders[-1], admin_id)
        coverage_event("handover round trip")
        self._call(device, "pull")  # the members' re-keys, then 'sezam push' re-keys what it held as admin
        self._push(device)
        state = teamlog.replay(self._server_log())
        assert teamlog.is_admin(state, admin_id), f"the role went back to {device}, the log disagrees\n" + self._trace()
        self._the_handover_granted_nothing(start, holders, sent_for)
        for holder in holders:
            for folder in state.folders:
                if state.folders[folder][-1][1] == holder:
                    coverage_event("handover: a folder waits for the admin's re-key")
                    continue
                if holder not in state.access.get(folder, {}):
                    assert not teamlog.may_hold_key(state, holder, teamlog.current_key(state, folder)), (
                        f"{self.members[holder].name} holds {folder}'s current key after the role went back\n"
                        + self._trace())

    # ── a second admin: a member A hands the admin role to for a while ──
    # INV-1: the log names the one admin (ROOT_CAUSE_PLAN S6); the server's
    # users.is_admin is a cache nobody decides by. A second account acts as
    # admin only after A's 'sezam team-log hand-over', until it hands it back.

    def _second_admins(self) -> list[str]:
        """Members A hands the role to when one of them revokes (appoint_admin)."""
        return [u for u in sorted(self.admins) if self._member_status(u) == "active"]

    def _admin_user_id(self) -> str:
        return self.devices[sorted(self.devices)[0]].vault.db.get_meta("user_id")

    @precondition(lambda self: not self._second_admins())
    @rule(data=st.data())
    def appoint_admin(self, data):
        """The operator picks the member A hands the admin role to when that
        member revokes someone (second_admin_revokes)."""
        user_id = self._pick(data, self._member_desktops(), "member")
        if user_id is None:
            return
        self._appoint(user_id)

    def _appoint(self, user_id: str) -> None:
        self.admins.add(user_id)
        coverage_event("second admin")
        self.log.append(f"operator: {self.members[user_id].name} is the second admin")

    @precondition(lambda self: self._second_admins())
    @rule(data=st.data(), failure=st.sampled_from([None, "before", "after"]))
    def second_admin_revokes(self, data, failure):
        """A hands the admin role to the second admin, who revokes a member A
        shared folders with (A's devices hold the envelopes and must re-key)
        and hands the role back; a revocation its failed push left queued
        goes out with that handover's push."""
        from sezam.vault.team_migration import hand_over_admin

        admin = self.members[data.draw(st.sampled_from(self._second_admins()), label="admin")]
        target = self._pick(data, [u for u in self._active_members() if u not in self.admins], "member")
        if target is None:
            return
        name = self.members[target].name
        if admin.user_id not in self._may_take_the_role(teamlog.replay(self._server_log())):
            self.log.append(f"{admin.name} cannot take the admin role now; {name} stays")
            return
        self._pull("A")  # takes over a key change another device made first
        if "A" in self.resync_due:  # compacted past A's checkpoint: the way out
            self._full_resync("A")
        dev = self._command("A")
        dirty_before = _dirty_ids(dev.vault)
        try:
            hand_over_admin(dev.vault, dev.client, admin.user_id, lambda _fp: True)
        except (RuntimeError, ValueError, teamlog.TeamLogError) as exc:
            coverage_event("handover refused")
            self.log.append(f"A: hand the admin role to {admin.name} refused: {exc}")
            return
        self._note_pushed("A", dirty_before)
        self.log.append(f"A: hands the admin role to {admin.name}")
        self._member_sync(admin.user_id)  # it pulls the role first
        client = self._new_client(admin.vault)
        before = _dirty_ids(admin.vault)
        undo = _fail_once(client, "POST", "/api/sync", failure) if failure else None
        try:
            count = revocation.revoke_member(admin.vault, client, target)
            self.log.append(f"{admin.name} (admin): revoke {name} -> re-keyed {count}")
        except RuntimeError as exc:
            self.log.append(f"{admin.name} (admin): revoke {name}: {type(exc).__name__}: {exc}")
        finally:
            if undo:
                undo()
        self._member_hands_over(admin.user_id, self._admin_user_id())
        if self._member_status(target) == "revoked":
            self.revoked.add(target)
            if self.granted[target]:
                coverage_event("second admin revokes a member the first admin shared with")
        self.log.append(f"   {name} is {self._member_status(target)} on the server")
        snap = self._learn(admin.name, self._member_snap(admin))
        for obj in before - _dirty_ids(admin.vault):
            if obj in snap:
                self._sent(admin.name, obj)
                self.server_known[obj] = self._closure(obj, snap[obj], sent_only=True)

    def _may_take_the_role(self, state) -> list[str]:
        return [
            u for u in self._member_desktops()
            if u in state.members and state.members[u].active and not teamlog.is_admin(state, u)
            and u not in self.waiting and u not in self.unconfirmed
        ]

    def _member_hands_over(self, from_id: str, to_id: str) -> None:
        """A member desktop that holds the admin role syncs, then hands it on."""
        from sezam.vault.team_migration import hand_over_admin

        name = self.members[from_id].name
        to = self.members[to_id].name if to_id in self.members else "the admin"
        for attempt in range(2):
            client = self._new_client(self.members[from_id].vault)
            try:
                client.pull()
                revocation.push_with_queued_revocations(self.members[from_id].vault, client)
                hand_over_admin(self.members[from_id].vault, client, to_id, lambda _fp: True)
                break
            except (RuntimeError, ValueError, teamlog.TeamLogError) as exc:
                self.log.append(f"{name}: hand the admin role to {to} refused: {exc}")
                if attempt == 1:
                    raise AssertionError(f"{name} cannot hand the admin role to {to}: {exc!r}\n" + self._trace()) from exc
                self._member_sync(from_id)  # settles its conflicts, as the refusal says
        self.log.append(f"{name}: hands the admin role " + ("back" if to_id not in self.members else f"to {to}"))
        if to_id == self._admin_user_id():
            # The role is back once A's devices pulled it: until then their own
            # log names the second admin and refuses A's team writes (INV-5).
            for device in sorted(self.devices):
                self._pull(device)

    def _the_handover_granted_nothing(self, start, holders: list[str], sent_for: set) -> None:
        """M1, checked after each hop: no access.set for a member the role went
        to, except what the admin had queued for them before the handover."""
        state = teamlog.replay(self._server_log())
        for user_id in holders:
            changed = {
                folder: (start.access.get(folder, {}).get(user_id), state.access.get(folder, {}).get(user_id))
                for folder in set(start.access) | set(state.access)
                if state.access.get(folder, {}).get(user_id) != start.access.get(folder, {}).get(user_id)
                and (user_id, folder) not in sent_for
            }
            assert not changed, (
                f"a handover changed {self.members[user_id].name}'s access: {changed}\n" + self._trace())

    @invariant()
    def the_server_log_follows_the_rules(self):
        """INV-1/INV-2: what the server stored replays under today's rules,
        holds no forged record and has one admin at its head."""
        if not hasattr(self, "db"):
            return
        records = self._server_log()
        state = teamlog.TeamState()
        for record in records:
            refusal = teamlog.todays_rules_refusal(state, teamlog.parse_body(record["body"]))
            assert refusal is None, f"the server stored a record today's rules refuse: {refusal}\n" + self._trace()
            try:
                state = teamlog.replay([record], state)
            except teamlog.TeamLogError as exc:
                raise AssertionError(f"the server stored a log the rules refuse: {exc}\n" + self._trace()) from exc
        assert not self._forged_in("the server", records), "the server stored a forged record\n" + self._trace()
        if records:
            assert teamlog.admin_policy_refusal(state) is None, "server log head: more than one admin\n" + self._trace()

    @invariant()
    def every_device_holds_one_log(self):
        self._holds_one_log(settled=False)

    def _check_new_device_matches(self):
        super()._check_new_device_matches()
        self._holds_one_log(settled=True)

    def _holds_one_log(self, settled: bool):
        """No device accepted a record the true log does not have (fork,
        forgery) or a log that does not replay; the server's and each device's
        copy are one the other's prefix (a restored server is the shorter).

        Until it syncs, a device may hold a fork of its own account (goal
        #442): its records after it are ones a restore took from the server,
        and every record on both sides is this account's. Once settled, none,
        except on the desktop of a member the log removed
        (_removed_member_holds_its_fork)."""
        if not hasattr(self, "db"):
            return
        records = self._server_log()
        server = [teamlog.record_hash(r) for r in records]
        removed = self._removed_by_the_log(records)
        for name, vault in self._log_vaults():
            rows = vault.db.fetchall("SELECT body, sig FROM team_log ORDER BY seq")
            local = [teamlog.record_hash({"body": r["body"], "sig": r["sig"]}) for r in rows]
            assert not self._forged_in(name, [{"body": r["body"], "sig": r["sig"]} for r in rows]), (
                f"{name} holds a forged log record\n" + self._trace())
            n = min(len(local), len(server))
            fork = next((i for i in range(n) if local[i] != server[i]), None)
            account = vault.db.get_meta("user_id")
            if (not settled and fork and set(local[fork:]) <= getattr(self, "lost_by_restore", set())
                    and all(teamlog.parse_body(r["body"])["author"] == account
                            for r in list(rows[fork:]) + records[fork:])):
                coverage_event("a device holds its own account's fork until it syncs")
                continue
            if not settled and fork and set(local[fork:]) <= getattr(self, "lost_by_restore", set()):
                # Records of the true log the server lost, pulled before the
                # loss: held until their author makes them again (R16-H1,
                # deep stateful run on c6d3dff); settled, none.
                coverage_event("a device holds records the server lost until their author remakes them")
                continue
            if settled and fork is not None and account in removed:
                self._removed_member_holds_its_fork(name, vault, local, server, fork)
                continue
            assert local[:n] == server[:n], (
                f"{name}'s team log forks from the server's at record "
                f"{next(i for i in range(n) if local[i] != server[i])}\n" + self._trace())

    def _removed_unknown_to_the_server(self) -> set[str]:
        """R13 removed-holds-key: the members the server's log removed that a
        reseeded server does not know (their rejoin is refused)."""
        removed = self._removed_by_the_log(self._server_log())
        return {u for u in removed if self._member_status(u) is None}

    def _removed_by_the_log(self, records: list[dict]) -> set[str]:
        """Member accounts the server's log names as removed and the server
        no longer signs in (revoked, or, R13 d13-sae1, unknown to a reseeded
        server: its rejoin is refused, the log removes it)."""
        state = teamlog.replay(records) if records else None
        return {u for u in self.members if state is not None and u in state.members
                and not state.members[u].active and self._member_status(u) in ("revoked", None)}

    def _removed_member_holds_its_fork(self, name: str, vault, local: list[str], server: list[str],
                                       fork: int) -> None:
        """Plan WP0b, R13 deep tldk1: a member the log removed cannot sign in
        any more, so its desktop never pulls the log that removed it. Its copy
        may fork from the server's where the server lost the log and the
        records were made again (m10's own member.add): the copy is the
        server's up to the fork, its side after the fork is records the server
        lost (no record the true log never had: the forged check above), and
        it holds none of the server's records after the fork (a log is taken
        whole or not at all). It is not told to rejoin or to forget the
        pinned log (INV-8): its sync is refused as a removed account's."""
        coverage_event("a removed member's desktop keeps the copy it held before the server lost its log")
        lost = getattr(self, "lost_by_restore", set())
        assert set(local[fork:]) <= lost, (
            f"{name} (removed) holds records after the fork at {fork} the server never lost\n" + self._trace())
        assert not set(local[fork:]) & set(server[fork:]), (
            f"{name} (removed) holds the server's log in part after the fork at {fork}\n" + self._trace())
        reseed = pending_store.reseed_state(vault.db) or ""
        offered = [s.resolve for s in pending_states(vault) if "forget-pin" in s.resolve or "rejoin" in s.resolve]
        assert not reseed.startswith("rejoin") and not offered, (
            f"{name} (removed) is offered a way back: {reseed or offered}\n" + self._trace())

    @invariant()
    def an_envelope_goes_with_its_access(self, settled: bool = False):
        """INV-6: a grant's envelope and its access.set land in one request.
        A live envelope an admin sealed to a member for a key the log knows
        is there only while the log gives that member the folder.

        A server that lost its log and took back a shorter copy (another
        device's) lacks the grant until the device that made it puts its
        record back (R15 #441, default run on 4ee7d65): until then the
        grant is in that device's copy, which continues the server's.

        r12 sa (manual stateful-deep 48687804982 on 5daefb7): or, once that
        device followed the server's log, which another device of the account
        wrote on (team_log_fork.follow_fork), until its push makes the grant
        again: the record left its copy and the access.set waits in its
        queue. Only a grant whose record a restore took from the server
        (_note_grants_lost), queued on a device of the admin that signed the
        envelope and withdrew records the server lost; settled, none."""
        from sezam.vault import team_log_withdrawn
        from sezam.vault.team_log_state import queued_changes

        if not hasattr(self, "db"):
            return
        records = self._server_log()
        if not records:
            return
        state = teamlog.replay(records)
        server = [teamlog.record_hash(r) for r in records]
        remade: set[tuple] = set()
        for _name, vault in [] if settled else self._log_vaults():
            account = vault.db.get_meta("user_id")
            if teamlog.is_admin(state, account) and team_log_withdrawn.withdrawn(vault.db) & getattr(
                    self, "lost_by_restore", set()):
                remade |= {(account, data.get("folder"), data.get("user_id"))
                           for kind, data in queued_changes(vault.db)
                           if kind == "access.set" and data.get("level") in ("read", "write")}
        remade &= getattr(self, "grants_lost_by_restore", set())
        ahead = []
        for _name, vault in self._log_vaults():
            rows = [{"body": r["body"], "sig": r["sig"]}
                    for r in vault.db.fetchall("SELECT body, sig FROM team_log ORDER BY seq")]
            hashes = [teamlog.record_hash(r) for r in rows]
            if len(rows) > len(records) and hashes[:len(records)] == server:
                ahead.append(teamlog.replay(rows))
                continue
            # Or forks from it with records the server lost only (deep stateful
            # run on c6d3dff: the log lost, another device of the account
            # wrote on what it put back); that device makes them again.
            fork = next((i for i in range(min(len(hashes), len(server))) if hashes[i] != server[i]), None)
            if fork and set(hashes[fork:]) <= getattr(self, "lost_by_restore", set()):
                ahead.append(teamlog.replay(rows))
        # Capability review run 652 (@36): no exception for a deleted folder's
        # key; another device may restore the folder, so the share's withdrawal
        # re-keys it at once (pending_states.leaked_grant_keys).
        live = {obj["id"] for obj in self.db._storage.get("vault_objects", [])
                if obj["object_type"] == "node" and not obj.get("is_deleted")}
        for obj in self.db._storage.get("vault_objects", []):
            target = obj.get("target_user_id")
            if obj["object_type"] != "envelope" or obj.get("is_deleted") or target not in self.members:
                continue
            if obj.get("owner_id") == target or target not in state.members or teamlog.is_admin(state, target):
                continue
            if not state.members[target].active:
                # member.remove lands before the re-key (revoke_member); the
                # key it held is retired by that re-key, not by this envelope.
                continue
            folder, gen = state.dek_index.get(obj.get("parent_ref"), (None, None))
            if folder is None or gen != len(state.folders[folder]) - 1:
                continue  # not a log key, or an older generation (kept for history)
            if not state.access.get(folder, {}).get(target) and any(
                    copy.access.get(folder, {}).get(target) for copy in ahead):
                coverage_event("a grant waits in a device's copy the restored server lost")
                continue
            if any(len(copy.folders.get(folder, [])) - 1 > gen for copy in ahead):
                # R18 #518 (second_admin default run): the admin's re-key that
                # withdrew the key from a former admin waits in the same way.
                coverage_event("a re-key waits in a device's copy the restored server lost")
                continue
            if not state.access.get(folder, {}).get(target) and (
                    obj.get("signature_user_id"), folder, target) in remade:
                coverage_event("a grant a followed fork left behind waits in its device's queue")
                continue
            if not settled and target in state.former_admins.get(folder, ()) and folder not in live:
                # Manual stateful-deep 46992891479 (SecondAdminMachine@69, @70):
                # the second admin re-keys what A made only where the folder
                # is; tombstone GC took this one, so the handover's envelope of
                # its key stays with them, back as a member, until A's next
                # push re-keys it (rekey_after_handover). The settle checks it.
                coverage_event("a former admin's envelope of a collected folder waits for the admin's push")
                continue
            assert state.access.get(folder, {}).get(target), (
                f"{self.members[target].name} has an envelope of {folder}'s current key "
                f"({obj.get('parent_ref')}) the log gives them no access to (envelope {obj['id']} "
                f"by {obj.get('signature_user_id')}, commit {obj.get('commit_seq')})\n" + self._trace())

    @invariant()
    def a_waiting_member_has_a_way_out(self):
        """INV-7: a member waiting for records a restored server lost waits
        for records some device of the admin still holds."""
        if not hasattr(self, "db"):
            return
        held = max([len(self._server_log())] + [
            len(dev.vault.db.fetchall("SELECT seq FROM team_log")) for dev in self.devices.values()])
        for user_id in self._waiting_members():
            mine = len(self.members[user_id].vault.db.fetchall("SELECT seq FROM team_log"))
            assert mine <= held, (
                f"{self.members[user_id].name} waits for team log records nobody holds\n" + self._trace())


class SecondAdminMachine(TeamLogMachine):
    """Starts with a second admin: random runs seldom get there (an invite, a
    member sync and the appointment first), and its revocation of a member
    the first admin shared with needs a second member on top."""

    def __init__(self):
        super().__init__()
        admin = self._active_members()[0]
        self._member_sync(admin)
        self._invite_member("A")
        member = next(u for u in self._active_members() if u != admin)
        self._grant("A", member, self._folders("A")[0], "write")
        self._appoint(admin)


class _Scripted:
    """A stand-in for st.data() that answers each draw from a script by label."""

    def __init__(self, **answers):
        self.answers = answers

    def draw(self, _strategy, label=None):
        return self.answers[label]


def test_sync_state_machine_stale_second_process_pull(loopback_server, monkeypatch):
    """Review 7c10379: random runs seldom line these steps up - a second
    process opened on A, a password change in A's CLI, a folder B makes under
    the new account KEK, then a pull of A's second process. Before the fix that
    pull put B's DEK on A's foreign list for good."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.open_second_process(_Scripted(device="A"))
        machine.change_password(_Scripted(device="A"), None)
        machine.pull(_Scripted(device="B"), None)
        machine.create_folder(_Scripted(device="B", parent="ROOT"))
        machine.push(_Scripted(device="B"), None)
        # The rule asserts the harm (no own DEK of A foreign) after the stale
        # pull and after A's own pull; on 63ecc65~1 it fails there.
        machine.second_process_pull(_Scripted(device="A"))
        assert any(line.startswith("A: pull") for line in machine.log[-2:]), machine._trace()
    finally:
        machine.teardown()


@pytest.mark.parametrize("trigger", ["check_token", "gone"])
def test_sync_state_machine_full_resync_lies(loopback_server, monkeypatch, trigger):
    """Review 7c10379 H1: B sees the DEK wraps from before A's password change,
    takes the change over, then the server makes up a rollback (or 410) and
    answers B's full resync with those old wraps. Before the fix B's DEKs went
    back to them and its vault opened with neither password."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.pull(_Scripted(device="B"), None)
        machine.change_password(_Scripted(device="A"), None)
        machine.push(_Scripted(device="A"), None)
        machine.pull(_Scripted(device="B"), None)
        machine.server_lies_into_full_resync(_Scripted(device="B"), trigger, True)
        assert any("old DEK wraps" in line for line in machine.log), (
            "the lie had no old wraps to send\n" + machine._trace())
    finally:
        machine.teardown()


@pytest.mark.parametrize("gc", [False, True])
def test_sync_state_machine_from_zero_list_leaves_out_held_objects(loopback_server, monkeypatch, gc):
    """R12-N1 (review 12 of d70aba5): a 410, then a list from 0 without a
    folder and its item the device holds. R11-P0-4 deleted both. They stay;
    the settle agrees. With gc: B deleted another item meanwhile and the
    tombstone GC collected it; A keeps it too, named, and the user deletes it
    there (the way out 'sezam status' names)."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SyncMachine.server = loopback_server
    machine = SyncMachine()
    try:
        had = set(machine._folders("A"))
        machine.create_folder(_Scripted(device="A", parent="ROOT"))
        (folder,) = set(machine._folders("A")) - had
        machine.create_entry(_Scripted(device="A", folder=folder))
        machine.create_entry(_Scripted(device="A", folder=folder))
        kept, doomed = sorted(row["id"] for row in machine.devices["A"].vault.db.fetchall(
            "SELECT id FROM entries WHERE node_id = ?", (folder,)))
        machine.push(_Scripted(device="A"), None)
        machine.pull(_Scripted(device="A"), None)
        machine.pull(_Scripted(device="B"), None)
        if gc:
            machine.delete_entry(_Scripted(device="B", entry=doomed))
            machine.push(_Scripted(device="B"), None)
            machine.gc_tombstones()
        else:
            machine.create_entry(_Scripted(device="B", folder=folder))
            machine.push(_Scripted(device="B"), None)
        machine.zeroed_list_after_a_410_leaves_out_held_objects(
            _Scripted(device="A", **{"left out": [folder, kept]}))
        held = {row["id"] for row in machine.devices["A"].vault.db.fetchall(
            "SELECT id FROM entries WHERE is_deleted = 0 UNION SELECT id FROM nodes WHERE is_deleted = 0")}
        assert {folder, kept} <= held, machine._trace()
        assert gc == (doomed in (machine.devices["A"].vault.db.get_meta_json("not_in_servers_full_list") or [])), (
            machine._trace())
        machine.settle(_Scripted(**{"keep (n-th conflict)": ["server"] * 8}))
    finally:
        machine.teardown()


@pytest.mark.parametrize("trigger", ["check_token", "gone"])
def test_sync_state_machine_full_resync_lies_about_a_new_key(loopback_server, monkeypatch, trigger):
    """Review 7c10379 R7-G (full suite run on d994f32): the old wrap is of a
    folder key B never held. A makes the folder, pushes, changes the password
    and pushes; the server makes B full-resync and answers with the key's copy
    from before the change. Before the fix B kept that copy, its checkpoint
    passed the current one, and the folder's entry never opened on B again."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        before = set(machine._folders("A"))
        machine.create_folder(_Scripted(device="A", parent="ROOT"))
        (folder,) = set(machine._folders("A")) - before
        machine.create_entry(_Scripted(device="A", folder=folder))
        machine.push(_Scripted(device="A"), None)
        machine.change_password(_Scripted(device="A"), None)
        machine.push(_Scripted(device="A"), None)
        machine.server_lies_into_full_resync(_Scripted(device="B"), trigger, True)
        assert any("old DEK wraps" in line for line in machine.log), (
            "the lie had no old wraps to send\n" + machine._trace())
        machine._settle(lambda _obj: "server")
        unreadable = {obj: state for obj, state in snapshot(machine.devices["B"].vault).items()
                      if state[1].startswith("<unreadable")}
        assert not unreadable, f"B: {unreadable} stay unreadable after the settle\n" + machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_password_change_after_a_lying_full_resync(loopback_server, monkeypatch):
    """Review 7c10379 R7-G (found once the test above was fixed): B changes the
    password; the server makes A full-resync and answers with the DEK copies
    from before (A keeps its own, re-wrapped by the takeover, at the old
    version). A's own password change then re-wraps them at the version B's
    already has. Before the fix the push raised the server's raw 409 on every
    try: the pull it made first brings nothing past the checkpoint."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.change_password(_Scripted(device="B"), None)
        machine.push(_Scripted(device="B"), None)
        machine.server_lies_into_full_resync(_Scripted(device="A"), "check_token", True)
        assert any("old DEK wraps" in line for line in machine.log), (
            "the lie had no old wraps to send\n" + machine._trace())
        machine.change_password(_Scripted(device="A"), None)
        assert "A" in machine.resync_due, "A's password change named no full resync\n" + machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_gc_floor_lie_over_a_tombstone(loopback_server, monkeypatch):
    """R15 #428 (INV-3): random runs seldom line up a tombstone, an older
    version of it on the wire and another device's new commit. A deletes an
    entry B made; the server serves B's version 1 again with B's next folder
    and a GC floor above A's tombstone. Before the fix A had the entry back."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.create_folder(_Scripted(device="B", parent="ROOT"))
        folder = machine._folders("B")[0]
        machine.create_entry(_Scripted(device="B", folder=folder))
        machine.push(_Scripted(device="B"), None)
        machine.pull(_Scripted(device="A"), None)
        entry = machine._entries("A")[0]
        machine.delete_entry(_Scripted(device="A", entry=entry))
        machine.push(_Scripted(device="A"), None)
        machine.pull(_Scripted(device="A"), None)
        machine.server_lies(_Scripted(device="A", maker="B", revived=entry), "gc_floor")
        assert any("over its tombstone" in line for line in machine.log), machine._trace()
        assert entry in machine._entries("A", deleted=True), machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_lying_full_resync_under_a_pending_key_change(loopback_server, monkeypatch):
    """Review a159e97 (state machine, seed 949494): A's org recovery reached the
    server but A never heard back, so A still holds it as pending. The server
    makes up a rollback and answers A's full resync with the DEK wraps from
    before. A refuses (nothing opens them under the new KEK) and rolls back;
    the harness took that refusal for a crash. The settle then converges."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.change_password(_Scripted(device="A"), None)
        machine.push(_Scripted(device="A"), None)
        machine.setup_org_recovery(_Scripted(device="A"))
        machine.push(_Scripted(device="A"), None)
        machine.org_recovery("after")
        assert machine.devices["A"].client.has_pending_key_change(), machine._trace()
        machine.server_lies_into_full_resync(_Scripted(device="A"), "check_token", True)
        assert any("refused the lie" in line for line in machine.log), machine._trace()
        machine._settle(lambda _obj: "server")
        unreadable = {obj: state for obj, state in snapshot(machine.devices["A"].vault).items()
                      if state[1].startswith("<unreadable")}
        assert not unreadable, f"A: {unreadable} stay unreadable after the settle\n" + machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_server_lies_about_org_recovery(loopback_server, monkeypatch):
    """Review e443cbc #428 (INV-3): the status names another recovery key of
    the admin while A's setup still waits for the log. A stopped sending it and
    deleted its recovery key; the shares handed out opened nothing. A keeps the
    key now (the rule checks), and after the settle tells the admin the server
    lacks it."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        with monkeypatch.context() as lost:  # the registration's answer is lost: it waits
            lost.setattr(SyncClient, "store_org_recovery", lambda *_a: (_ for _ in ()).throw(
                ConnectionResetError("connection reset by peer")))
            machine.setup_org_recovery(_Scripted(device="A"))
        machine.server_lies_about_org_recovery()
        machine._settle(lambda _obj: "server")
        # Withheld: the server never took it, and A says so.
        assert org_recovery_server.registration_issue(machine.devices["A"].vault) == "withheld", machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_rotation_reply_lost_then_pushed_again(loopback_server, monkeypatch):
    """Goal #443, default run on the #443 branch: B's identity rotation landed
    and its reply was lost. The next push carries the rotation again; its key
    vouchers needed the key the rotation retires, which the server no longer
    serves as the account's, and every push of B stopped there."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.rotate_identity(_Scripted(device="B"), "after")
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_rotation_after_a_sent_delete_restored_here(loopback_server, monkeypatch):
    """Review c02cc47 R17-P1 (derandomized default run on ecd31cb): B deletes a
    folder and pushes, restores it from the trash and rotates its identity
    before the restore goes out. An unsent change counted for no held copy, so
    the deletion the server took from B, signed by the key the rotation
    retires, was left out of its lists: every push of B was refused as
    key_vouchers_incomplete."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        folder = sorted(machine._folders("B"))[0]
        machine.delete_folder(_Scripted(device="B", folder=folder))
        machine._push("B")
        (item,) = [i for i in trash.list_trash(machine.devices["B"].vault) if i["id"] == folder]
        machine.restore_from_trash(_Scripted(device="B", **{"trash item": item}))
        machine.rotate_identity(_Scripted(device="B"), None)
        assert "key_vouchers_incomplete" not in machine._trace(), machine._trace()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.parametrize("how", ["new_device", "full_resync", "web"])
def test_sync_state_machine_server_holds_a_leaked_retired_key(loopback_server, monkeypatch, how):
    """Goal #443 (review e443cbc R15, INV-3): after A's identity rotation the
    server signs the next version of an entry with A's retired key and serves
    a bound over it. Before #443 a new device, a full resync and every web
    sign-in took it (the bound and the object's commit_seq were the server's
    word); a retired key now counts only for versions a voucher list names."""
    if how == "web" and not NODE:
        pytest.skip(node_problem())
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.rotate_identity(_Scripted(device="A"), None)
        machine._settle(lambda _obj: "server")
        assert machine._retired_signers(), machine._trace()
        admin = machine.devices["A"].vault.db.get_meta("user_id")
        signed = sorted(o["id"] for o in machine.db._storage["vault_objects"]
                        if o.get("object_type") == "entry" and not o.get("is_deleted")
                        and o.get("signature_user_id") == admin)
        assert signed, machine._trace()
        machine.with_a_leaked_retired_key_the_server_forges(
            _Scripted(**{"leaked key": 0, "object": signed[0], "device": "B"}), how)
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.parametrize("how", ["pull", "full_resync"])
@pytest.mark.parametrize("change", ["deleted", "parent"])
def test_sync_state_machine_leaked_key_signs_a_held_version_again(loopback_server, monkeypatch, change, how):
    """R17-N1 (review c02cc47): after A's identity rotation the server signs a
    version B holds again with A's retired key, at the same version with other
    signed fields. B took it as the copy it held (the voucher named the payload
    hash, against_held compared it alone)."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.rotate_identity(_Scripted(device="A"), None)
        machine._settle(lambda _obj: "server")
        assert machine._retired_signers(), machine._trace()
        admin = machine.devices["A"].vault.db.get_meta("user_id")
        storage = machine.db._storage["vault_objects"]
        signed = sorted(o["id"] for o in storage if o.get("object_type") == "entry" and not o.get("is_deleted")
                        and o.get("signature_user_id") == admin)
        assert signed, machine._trace()
        parent = next(o["parent_ref"] for o in storage if o["id"] == signed[0])
        folder = sorted(o["id"] for o in storage if o.get("object_type") == "node" and not o.get("is_deleted")
                        and o["id"] != parent)[0]
        machine.zero_trust_in_a_held_version_a_leaked_key_signs_again(
            _Scripted(**{"leaked key": 0, "object": signed[0], "folder": folder, "device": "B"}), change, how)
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_delete_after_a_pull_the_leaked_key_rule_made(loopback_server, monkeypatch):
    """R12-N7c (review 12, SyncMachine seed 7070707 at CI's 300 examples): A
    moves E3 into F2 and sends it; B pulls it in the leaked-key rule, then
    deletes F1 (and F2, E3 with it). B saw the move: E3 goes to the trash with
    A's content and place. The rule's pull did not tell the model what B saw,
    so the settle called that delete A's move lost without a conflict."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SyncMachine.server = loopback_server
    machine = SyncMachine()
    try:
        names = {name: obj for obj, held in machine.names.items() for name in held}
        f1, f2, e3, e4 = names["F1"], names["F2"], names["E3"], names["E4"]
        machine.rotate_identity(_Scripted(device="A"), None)
        machine._settle(lambda _obj: "server")
        machine.move_entry(_Scripted(device="A", entry=e3, target=f2))
        machine.push(_Scripted(device="A"), None)
        machine.zero_trust_in_a_held_version_a_leaked_key_signs_again(
            _Scripted(**{"leaked key": 0, "object": e4, "device": "B"}), "deleted", "pull")
        assert snapshot(machine.devices["B"].vault)[e3] == (True, "E3", f2), machine._trace()
        machine.delete_folder(_Scripted(device="B", folder=f1))
        machine._settle(lambda _obj: "server")
        assert snapshot(machine.devices["A"].vault)[e3] == (False, "E3", f2), machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_restore_loses_a_password_change_and_the_rotation_on_it(
    loopback_server, monkeypatch,
):
    """R12-N7d (review 12, desktop 403 after taking keys over, seed 7070707):
    with a member in the team log, A changes the password (sent), rotates its
    identity (sent, reply lost); the server goes back to a backup from before
    both. A's push: 403 wrong_current_password, as advised A abandons the
    change with the server's password, and the server's account keys (sealed
    before A had the anchor) were refused as a downgrade: A pushed nothing
    ever again. The rotation goes out again from the server's keys."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SyncMachine.server = loopback_server
    machine = SyncMachine()
    try:
        machine._invite_member("A")
        machine.server_backup()
        machine.change_password(_Scripted(device="A"), None)
        machine.rotate_identity(_Scripted(device="A"), "after")
        machine.server_restore()
        before = set(machine.names)
        machine.create_entry(_Scripted(device="A", folder=sorted(machine._folders("A"))[0]))
        (entry,) = set(machine.names) - before
        machine._push("A")
        assert not [line for line in machine.log if "authenticated anchor" in line], machine._trace()
        machine._settle(lambda _obj: "server")
        vault = machine.devices["A"].vault
        assert vault.keypair.confirmed_genesis is not None, machine._trace()
        account = next(u for u in machine.db._storage["users"] if u["id"] == vault.db.get_meta("user_id"))
        assert bytes(account["signing_pk"]) == vault.keypair.signing_pk, machine._trace()
        assert snapshot(machine.devices["B"].vault)[entry][0], machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_takeover_after_a_lost_rotation_went_out_again(loopback_server, monkeypatch):
    """R12-N7e (review 12, seed 7070707; a targeted search of the 403 path):
    A rotates its identity, the server goes back to a backup from before it,
    B changes the password. A takes B's change over and sends its lost
    rotation again, under a new salt of B's password. B's next takeover was
    typed the first password: the model knew only the salts of its own
    password changes, so the honest refusal looked like a device locked out."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SyncMachine.server = loopback_server
    machine = SyncMachine()
    try:
        machine._invite_member("A")
        machine.server_backup()
        machine.rotate_identity(_Scripted(device="A"), None)
        machine.server_restore()
        machine.change_password(_Scripted(device="B"), None)
        before = set(machine.names)
        machine.create_entry(_Scripted(device="B", folder=sorted(machine._folders("B"))[0]))
        (entry,) = set(machine.names) - before
        for device in ("B", "A", "B", "A"):
            machine._push(device)
            machine._pull(device)
        machine._settle(lambda _obj: "server")
        assert machine.devices["A"].password == machine.devices["B"].password, machine._trace()
        assert snapshot(machine.devices["A"].vault)[entry][0], machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_refused_fingerprint_pinned_by_the_grants_pull(loopback_server, monkeypatch):
    """R12-N7f (review 12, seed 7070707 at CI's 300 examples): a new device C
    shares a folder with m6, and the server swaps m6's keys. The grant's pull
    first met m6's objects and pinned the swapped keys on first contact; the
    admin then refused their fingerprint (MemberKeyUnconfirmed), but the pin
    counted as older than the grant and stayed. Every later change m6 signed
    was held on C as a key change, and sync never settled."""
    from sezam.vault import pending_states

    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SyncMachine.server = loopback_server
    machine = SyncMachine()
    try:
        names = {name: obj for obj, held in machine.names.items() for name in held}
        machine._invite_member("A")
        member = list(machine.members)[0]
        machine.connect_another_device()
        machine._member_sync(member)
        machine.server_swaps_a_member_key(_Scripted(device="C", member=member, folder=names["F1"]), "write")
        assert "MemberKeyUnconfirmed" in machine.log[-1], machine._trace()
        real = machine.members[member].vault.keypair
        pin = machine.devices["C"].vault.db.fetchone("SELECT signing_pk FROM known_keys WHERE user_id = ?", (member,))
        assert pin is None or bytes(pin["signing_pk"]) == bytes(real.signing_pk), machine._trace()
        machine._member_sync(member)
        machine._pull("C")
        held = machine.devices["C"].vault.db.get_meta_json(pending_states.KEY_CHANGE_HELD_META)
        assert not held, machine._trace()
    finally:
        machine.teardown()


@pytest.mark.parametrize("key", field_lies.GENERIC)
def test_sync_state_machine_server_lies_in_a_field(loopback_server, monkeypatch, key):
    """Review e443cbc #428 (INV-3): each hint of the register without a rule
    of its own, lied about once in every way while A logs in, pushes an edit
    and pulls; the honest settle after converges.

    R13 deep d12-tl1: a lie in a push answer alone (the pull after it is
    honest) leaves no rollback flag behind: A needs no full resync."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        before = set(machine._folders("A"))
        machine.create_folder(_Scripted(device="A", parent="ROOT"))
        (folder,) = set(machine._folders("A")) - before
        machine.create_entry(_Scripted(device="A", folder=folder))
        machine.push(_Scripted(device="A"), None)
        machine.pull(_Scripted(device="B"), None)
        for how in range(3):
            machine.create_entry(_Scripted(device="A", folder=folder))
            machine.server_lies_in_a_field(_Scripted(device="A"), key, how)
            if key.startswith(("PushResponse.", "PushObjectResult.")):
                assert machine.devices["A"].vault.db.get_meta(SERVER_ROLLBACK_META) is None, (
                    f"a lie in {key} ({how}) of a push answer reads as a server that went back\n" + machine._trace())
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.skipif(not NODE, reason="the web tab needs Node >= 24.7")
def test_sync_state_machine_server_lies_to_the_web_in_a_field(loopback_server, monkeypatch):
    """Review 10 section 7 point 4: each hint of the register's web entries,
    lied about once (in one of its three ways, by turn) while the page signs
    in, retries and pulls, with a queued write of its own and A's edits in
    between; the honest settle after converges."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        folder = machine._folders("A")[0]
        machine.push(_Scripted(device="A"), None)
        machine.open_web_tab()
        for n, key in enumerate(field_lies.CLIENT_GENERIC["web"]):
            if n % 8 == 0:
                machine.web_create_entry(_Scripted(folder=folder), "before")  # queued in the page
                machine.create_entry(_Scripted(device="A", folder=folder))
                machine.push(_Scripted(device="A"), None)
            machine.server_lies_to_the_web_in_a_field(key, n % 3)
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def _phone_or_skip() -> None:
    if flutter() is None:
        if os.environ.get("SEZAM_REQUIRE_FLUTTER") == "1":
            pytest.fail("flutter is not installed but SEZAM_REQUIRE_FLUTTER=1")
        pytest.skip("flutter is not installed")


def test_sync_state_machine_phone_device(loopback_server, monkeypatch):
    """Review 10 section 6: the phone as a device of the machine. It writes
    while A writes; an entry edited on both is a conflict the phone's Sync
    dialog resolves, once with the server's copy and once with its own; the
    server lies to it in hints of the register's mobile entries; A changes
    the password. The settle converges with nothing lost or made up."""
    _phone_or_skip()
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        folder = machine._folders("A")[0]
        machine.push(_Scripted(device="A"), None)
        machine.open_phone()
        machine.phone_create_entry(_Scripted(folder=folder))
        machine.phone_create_folder(_Scripted(parent="ROOT"))
        machine.phone_sync("server")
        for keep in ("server", "mine"):
            entry = sorted(set(machine._entries("A")) & set(machine._phone_entries()))[0]
            machine.edit_entry(_Scripted(device="A", entry=entry))
            machine.push(_Scripted(device="A"), None)
            machine.phone_edit_entry(_Scripted(entry=entry))
            machine.phone_sync(keep)
        machine.phone_delete_entry(_Scripted(entry=machine._phone_entries()[-1]))
        keys = field_lies.CLIENT_GENERIC["mobile"]
        for n, key in enumerate(keys[:: max(1, len(keys) // 6)]):
            machine.server_lies_to_the_phone_in_a_field(key, n % 3)
        machine.change_password(_Scripted(device="A"), None)
        machine.phone_sync("server")
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_ai_kill_switch_under_any_condition(loopback_server, monkeypatch):
    """Review 10 sections 6 and 8 point 7: the kill switch as a permanent
    acceptance test in the state machine. 'ai on', then 'ai off' with the
    write lock held and the server down, a server backup taken while it is
    on, a password change, pulls, a full resync and a restore of that backup:
    the switch is off after each 'off' and stays off through all of it."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        for device in ("A", "B"):
            machine.ai_on(_Scripted(device=device))
            assert ai_access.read_state(machine.devices[device].vault).enabled, machine.log[-1]
        machine.server_backup()
        machine.ai_off(_Scripted(device="A"), True, True)
        machine.ai_off(_Scripted(device="B"), False, False)
        machine.ai_stays_off()
        machine.change_password(_Scripted(device="A"), None)
        for device in ("A", "B"):
            machine.pull(_Scripted(device=device), None)
            machine.ai_stays_off()
        machine.full_resync(_Scripted(device="B"))
        machine.server_restore()
        for device in ("A", "B"):
            machine.pull(_Scripted(device=device), None)
            machine.ai_stays_off()
        machine.ai_on(_Scripted(device="A"))
        assert ai_access.read_state(machine.devices["A"].vault).enabled, machine.log[-1]
        machine.ai_off(_Scripted(device="A"), True, False)
        machine.ai_off(_Scripted(device="A"), False, True)
        machine.ai_stays_off()
        assert machine.ai_braked == {"A", "B"}
        machine._settle(lambda _obj: "server")
        machine.ai_stays_off()
    finally:
        machine.teardown()


def test_sync_state_machine_restore_loses_another_accounts_rotation(loopback_server, monkeypatch):
    """Review a159e97 H11 (regression of 3d59ab3): the server is restored from
    a backup taken before the admin rotated their identity. The member's
    desktop had pulled the admin's records signed with the new key; its full
    resync kept them and sent them again, and checked against the key the
    server holds now each failed. Before the fix every sync of the member
    raised 'Invalid audit signature', full resync included."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine._member_sync(member)
        machine.server_backup()
        machine.rotate_identity(_Scripted(device="A"), None)
        machine._member_sync(member)
        machine.server_restore()
        machine._member_sync(member)
        machine._member_sync(member)
        machine._settle(lambda _obj: "server")
        machine._member_sync(member)
        machine._check_new_device_matches()
    finally:
        machine.teardown()


@pytest.mark.parametrize("failure", [None, "after"])
def test_sync_state_machine_second_admin_revokes_a_member_of_the_first(loopback_server, monkeypatch, failure):
    """Review 7c10379 (state machine: the second admin gets stuck): the second
    admin revokes a member the first admin shared a folder with. The second
    admin's desktop holds the envelope but not the folder's key. Before the fix
    its re-key opened that key, the member stayed queued and every later push
    of that desktop raised CryptoError ('Decryption failed.')."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        (admin,) = machine._second_admins()
        machine._invite_member("A")
        target = next(u for u in machine._active_members() if u not in machine.admins)
        machine._grant("A", target, machine._folders("A")[0], "read")
        machine._member_sync(admin)
        machine.second_admin_revokes(_Scripted(admin=admin, member=target), failure)
        assert target in machine.revoked, machine._trace()
        machine._settle(lambda _obj: "server")  # the member desktops end with nothing waiting
    finally:
        machine.teardown()


def _restore_between_revoke_and_rekey(machine, who: str) -> str:
    """A shares a folder with a member and the member is revoked from ``who``
    (an admin device or the second admin); the backup is taken after the
    server revoked them and before the re-key landed; the re-key lands and
    every desktop pulls it; the server is restored. Returns the member."""
    machine._invite_member("A")
    member = next(u for u in machine._active_members() if u not in machine.admins)
    machine._grant("A", member, machine._folders("A")[0], "read")
    if who == "second":
        (admin,) = machine._second_admins()
        machine._member_sync(admin)
        machine.second_admin_revokes(_Scripted(admin=admin, member=member), "before")
    else:
        machine.pull(_Scripted(device=who), None)
        machine.revoke(_Scripted(device=who, member=member), "before")
    assert member in machine.revoked, machine._trace()
    machine.server_backup()
    machine._settle(lambda _obj: "server")
    machine.server_restore()
    return member


def test_sync_state_machine_restore_takes_back_a_member_rekey(loopback_server, monkeypatch):
    """Review 7c10379 R7-G (state machine, found probing the counterexample
    below): a member desktop pulled a folder of A's re-keyed after a
    revocation; the server is restored from a backup taken before the re-key.
    Before the fix its 'sezam pull --full-resync' kept the folder on the
    re-key's DEK the server lost, pruned that DEK and failed the commit on a
    foreign key (IntegrityError) every time."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = _restore_between_revoke_and_rekey(machine, "A")
        desktops = [u for u in machine._member_desktops() if u != member]
        assert desktops, machine._trace()
        for user_id in desktops:
            machine._member_sync(user_id)
        assert any("full resync" in line for line in machine.log[-4:]), machine._trace()
    finally:
        # Only the member desktops here; the settle of the admins' devices
        # after this restore is the next test's.
        machine.second.update({f"device {name}": dev.vault for name, dev in machine.devices.items()})
        machine.devices = {}
        machine.teardown()


@pytest.mark.parametrize("who", ["A", "B", "second"])
def test_sync_state_machine_restore_brings_back_a_revoked_envelope(loopback_server, monkeypatch, who):
    """Review 7c10379 (state machine: a revoked member keeps a live envelope):
    the backup was taken after the server revoked the member and before the
    re-key withdrew their envelope. Restored, the server holds it live again;
    A's devices had withdrawn it and ignored it as a replay, so its tombstone
    never went out again."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    machine_cls = SecondAdminMachine if who == "second" else TeamLogMachine
    machine_cls.server = loopback_server
    machine = machine_cls()
    try:
        _restore_between_revoke_and_rekey(machine, who)
        machine._settle(lambda _obj: "server")  # _check_members: no live envelope of a revoked member
    finally:
        machine.teardown()


def test_sync_state_machine_made_up_member(loopback_server, monkeypatch):
    """Review 7c10379 H2: a folder shared with a member, an account 'Eve' the
    server made up with an envelope she signed herself on that folder's key,
    then the member's revocation re-keys the folder. Before the fix the new
    key went to Eve too."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        folder = machine._folders("A")[0]
        machine.invite_member(_Scripted(device="A"))
        member = machine._active_members()[0]
        machine.grant(_Scripted(device="A", member=member, folder=folder), "read")
        machine.server_makes_up_a_member(_Scripted(device="A", folder=folder, eve_writes=None))
        assert machine.made_up, "no account was made up\n" + machine._trace()
        machine.pull(_Scripted(device="A"), None)
        machine.revoke(_Scripted(device="A", member=member), None)
        assert any("re-keyed 1" in line for line in machine.log), "no re-key\n" + machine._trace()
        machine.no_key_for_made_up_accounts()
    finally:
        machine.teardown()


def test_sync_state_machine_rekey_landed_with_its_reply_lost_is_not_abandoned(loopback_server, monkeypatch):
    """Nightly run 44891798136 on e443cbc (SecondAdmin, capability run 437):
    a member's re-key batch reached the server and its reply was lost; then
    the server made up a head, so the device full-resynced, and the way out
    of the pending re-key was 'abandon-rekey'. Nothing local said the batch
    had landed (no reply, no pull since), so abandon took the folders back
    under the old key and deleted the new one, which the server kept: the
    resync brought the folder back bound to a key this device no longer had
    and the subfolder could not be opened ('Decryption failed')."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        folder = machine._folders("A")[0]
        machine.create_folder(_Scripted(device="A", parent=folder))
        sub = next(f for f in machine._folders("A") if f != folder and machine.devices["A"].vault.db.fetchone(
            "SELECT 1 FROM nodes WHERE id = ? AND parent_id = ?", (f, folder)))
        machine.create_entry(_Scripted(device="A", folder=folder))
        machine.push(_Scripted(device="A"), None)
        machine.invite_member(_Scripted(device="A"))
        member = machine._active_members()[0]
        machine.grant(_Scripted(device="A", member=member, folder=folder), "write")
        machine.pull(_Scripted(device="A"), None)
        machine.revoke(_Scripted(device="A", member=member), "after")
        pending = pending_store.rekey_batch(machine.devices["A"].vault.db)
        new_deks = set(pending["dek_map"].values())
        assert new_deks, "no re-key pending\n" + machine._trace()
        assert {o["id"] for o in machine.db._storage["vault_objects"]} & new_deks, (
            "the batch did not reach the server\n" + machine._trace())
        machine.server_lies_into_full_resync(_Scripted(device="A"), "check_token", False)
        machine.full_resync(_Scripted(device="A"))
        machine.rename_folder(_Scripted(device="A", folder=sub))
        machine._settle(lambda _obj: "server")
        assert not any("requeued': True" in line for line in machine.log), (
            "a batch the server holds was undone here\n" + machine._trace())
    finally:
        machine.teardown()


def test_sync_state_machine_rekey_below_a_folder_deleted_elsewhere_survives_a_full_resync(
    loopback_server, monkeypatch,
):
    """Nightly run on e443cbc (goal #429 b): a member's re-key waited, another
    device deleted the folder above the re-keyed one, and the way out of the
    pending re-key before a full resync was 'abandon-rekey'. The resync kept
    the folder (it holds the re-keyed work) but queued it again without the
    mark that it brings the folder back, so the re-key batch went without it
    and the server refused the subfolder ('parent folder is deleted') on
    every sync."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        folder = machine._folders("A")[0]
        machine.create_folder(_Scripted(device="A", parent=folder))
        sub = next(f for f in machine._folders("A") if f != folder and machine.devices["A"].vault.db.fetchone(
            "SELECT 1 FROM nodes WHERE id = ? AND parent_id = ?", (f, folder)))
        machine.create_entry(_Scripted(device="A", folder=sub))
        machine.push(_Scripted(device="A"), None)
        machine.pull(_Scripted(device="B"), None)
        machine.invite_member(_Scripted(device="A"))
        member = machine._active_members()[0]
        machine.grant(_Scripted(device="A", member=member, folder=sub), "write")
        machine.pull(_Scripted(device="A"), None)
        machine.revoke(_Scripted(device="A", member=member), "before")
        assert pending_store.rekey_batch(machine.devices["A"].vault.db), "no re-key pending\n" + machine._trace()
        entry = machine.devices["A"].vault.db.fetchone("SELECT id FROM entries WHERE node_id = ?", (sub,))["id"]
        machine.edit_entry(_Scripted(device="A", entry=entry))
        machine.delete_folder(_Scripted(device="B", folder=folder))
        machine.push(_Scripted(device="B"), None)
        machine.pull(_Scripted(device="A"), None)
        machine.abandon_rekey(_Scripted(device="A"))
        machine.full_resync(_Scripted(device="A"))
        db = machine.devices["A"].vault.db
        # RC1 #528 rule (b): B's delete on the server wins; the edit below it
        # went to the saved copy and nothing brings the folder back.
        row = db.fetchone("SELECT is_deleted FROM nodes WHERE id = ?", (folder,))
        assert row is None or row["is_deleted"], machine._trace()
        assert not outbox.revived_folders(db), machine._trace()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.parametrize("where", ["root", "unknown parent"])
def test_sync_state_machine_made_up_admin_writes_below_the_root(loopback_server, monkeypatch, where):
    """Capability run 196 (review a159e97 H2, 7c10379 H4): 'Eve', an account
    the server made up, signs an envelope (only an admin may push one) and in
    the same push a folder directly below A's root or below a folder id that
    does not exist. A pull counted her an admin from that envelope and applied
    the folder below the root on A and B; on 8fbca52 the invariant fails."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        folder = machine._folders("A")[0]
        machine.server_makes_up_a_member(_Scripted(device="A", folder=folder, eve_writes=where))
        assert machine.forged_by_made_up, "her folder did not land\n" + machine._trace()
        for device in ("A", "B"):
            machine.pull(_Scripted(device=device), None)
        machine.full_resync(_Scripted(device="B"))
        machine.no_folder_a_made_up_account_wrote()
        machine._settle(lambda _obj: "server")
        machine.no_folder_a_made_up_account_wrote()
    finally:
        machine.teardown()


@pytest.mark.parametrize("pinned", [False, True])
def test_sync_state_machine_swapped_member_key(loopback_server, monkeypatch, pinned):
    """Review 7c10379: /api/users answers a grant with a key the server made;
    first grant to the member, or one whose key the admin already pinned.
    Since S6.1 the invitation puts the member and their confirmed key in the
    team log, so the grant seals for the log's key and the swapped answer is
    never used: granted, and the rule opens the new envelope with the
    member's own key (the first grant's refusal of an unconfirmed key is
    tests/test_grant_folder_access.py)."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        folders = machine._folders("A")
        machine.invite_member(_Scripted(device="A"))
        member = machine._active_members()[0]
        if pinned:
            machine.grant(_Scripted(device="A", member=member, folder=folders[0]), "read")

        def envelopes() -> int:
            return sum(1 for o in machine.db._storage["vault_objects"] if o["object_type"] == "envelope"
                       and o.get("target_user_id") == member and not o.get("is_deleted"))

        before = envelopes()
        machine.server_swaps_a_member_key(_Scripted(device="A", member=member, folder=folders[-1]), "write")
        assert "-> granted" in machine.log[-1], machine._trace()
        assert envelopes() > before, machine._trace()
    finally:
        machine.teardown()


@pytest.mark.parametrize("rekey_failure", [None, "after"])
def test_sync_state_machine_pending_rotation_meets_a_member_rekey(loopback_server, monkeypatch, rekey_failure):
    """Review 1141a20 (R9-E, state machine seed 737373, second admin): B's
    identity rotation does not reach the server; A revokes a member and
    re-keys the folder shared with them. B's rotation carried a re-sealed
    envelope on the folder's old key, now re-wrapped without its folder, and
    the server refused the whole batch ('envelope references unknown DEK')
    on every push of B's."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine._invite_member("A")
        member = next(u for u in machine._active_members() if u not in machine.admins)
        machine._grant("A", member, machine._folders("A")[0], "write")
        machine._member_sync(member)
        machine.rotate_identity(_Scripted(device="A"), "after")
        machine.track_member_keys()  # an invariant: Hypothesis runs it after every step
        machine._settle(lambda _obj: "server")
        machine.rotate_identity(_Scripted(device="B"), "before")
        machine.track_member_keys()
        assert machine.devices["B"].client.has_pending_key_change(), machine._trace()
        machine.pull(_Scripted(device="A"), None)
        machine.revoke(_Scripted(device="A", member=member), rekey_failure)
        machine.track_member_keys()
        assert member in machine.revoked, machine._trace()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.parametrize("keep", ["local", "server"])
def test_sync_state_machine_unpulled_device_re_keys_what_another_re_keyed(loopback_server, monkeypatch, keep):
    """Review 4acfdde R11 #3 (reviewer's seed, second admin): the second admin
    revokes a member, B (not pulled) edits an entry in the member's folder and
    deletes the folder, A grants the folder to the second admin. A's push
    re-keys the folder; B's push re-keyed it again from its own copy and both
    batches landed. Once the folder came back, A and B each kept their own new
    key and the second admin held an envelope only on A's: they lost the
    folder."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        (admin,) = machine._second_admins()
        member = next(u for u in machine._active_members() if u not in machine.admins)
        folder = sorted(machine.granted[member])[0]
        entry = next(
            row["id"] for row in machine.devices["B"].vault.db.fetchall(
                "SELECT id FROM entries WHERE node_id = ? AND is_deleted = 0 ORDER BY id", (folder,)
            )
        )
        machine.edit_entry(_Scripted(device="B", entry=entry))
        machine.second_admin_revokes(_Scripted(admin=admin, member=member), None)
        machine.track_member_keys()
        machine.delete_folder(_Scripted(device="B", folder=folder))
        machine._grant("A", admin, folder, "read")
        machine.track_member_keys()
        machine._settle(lambda obj: keep if obj == entry else "server")
    finally:
        machine.teardown()


@pytest.mark.parametrize("keep", ["local", "server"])
def test_sync_state_machine_withdrawal_pulled_without_the_archive_keeps_own_key(loopback_server, monkeypatch, keep):
    """R18 #513 (manual mutant run 46488037634): mutant R15 (the pulled
    withdrawal of this account's own envelope applied at once) survived, as
    B now also opens the superseded key through the re-key's archive. Here
    the server withholds that archive from B's pull that brings A's re-key
    and the withdrawal: without the held envelope B's unsent entry, still
    sealed with the old key, never opened again ('No authorized team
    envelope opens this key'). Since R1 key_store keeps that key and plan
    WP3 seals the unsent delete again on the current key; the held envelope
    and R15 went (review 1 B2 of WP3)."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        (admin,) = machine._second_admins()
        member = next(u for u in machine._active_members() if u not in machine.admins)
        folder = sorted(machine.granted[member])[0]
        entry = next(
            row["id"] for row in machine.devices["B"].vault.db.fetchall(
                "SELECT id FROM entries WHERE node_id = ? AND is_deleted = 0 ORDER BY id", (folder,)
            )
        )
        machine.edit_entry(_Scripted(device="B", entry=entry))
        machine.second_admin_revokes(_Scripted(admin=admin, member=member), None)
        machine.track_member_keys()
        machine.delete_folder(_Scripted(device="B", folder=folder))
        machine._grant("A", admin, folder, "read")
        machine.track_member_keys()
        machine.push(_Scripted(device="A"), None)
        machine.server_withholds(_Scripted(device="B"), "dek_archive")
        # Plan WP3: B's unsent delete of the entry goes out on the folder's
        # current key (sealed again at the pull's end), and B still opens the
        # key the withdrawal took (key_store, R1; the held own envelope that
        # did this before is gone, review 1 B2).
        b = machine.devices["B"]
        header = bytes(b.vault.db.fetchone("SELECT encrypted_meta FROM entries WHERE id = ?", (entry,))[0])
        state = b.client.team_state()
        assert bytes_to_ulid(parse_envelope(header).dek_id) == teamlog.current_key(state, folder), machine._trace()
        b.vault.dek_mgr._dek_cache.clear()
        b.vault.dek_mgr.unlock_dek(state.folders[folder][-2][0])
        machine.track_member_keys()
        machine._settle(lambda obj: keep if obj == entry else "server")
    finally:
        machine.teardown()


@pytest.mark.parametrize("revoker", ["A", "second admin"])
def test_sync_state_machine_pending_rotation_meets_a_logged_member_remove(loopback_server, monkeypatch, revoker):
    """Review 4acfdde R11 #3 (reviewer's seed, second admin): B's identity
    rotation does not reach the server; a member is removed (a signed
    member.remove) and the folder shared with them re-keyed. B's push of the
    rotation was refused with 409 'envelope references unknown DEK'."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        (admin,) = machine._second_admins()
        member = next(u for u in machine._active_members() if u not in machine.admins)
        assert machine.granted[member], machine._trace()
        machine.rotate_identity(_Scripted(device="B"), "before")
        machine.track_member_keys()
        assert machine.devices["B"].client.has_pending_key_change(), machine._trace()
        if revoker == "A":
            machine.revoke(_Scripted(device="A", member=member), None)
        else:
            machine.second_admin_revokes(_Scripted(admin=admin, member=member), None)
        machine.track_member_keys()
        assert member in machine.revoked, machine._trace()
        machine.push(_Scripted(device="B"), None)
        machine.track_member_keys()
        assert "409" not in machine.log[-1] and "unknown DEK" not in machine._trace(), machine._trace()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_withheld_archive_then_a_stale_grant(loopback_server, monkeypatch):
    """Review 1141a20 (R9-E, state machine seed 626262, second admin): the
    second admin revokes a member, B re-keys the folder they shared, and C,
    not pulled, grants the folder to the second admin under its old key. The
    server withholds the re-key's archive from C's next pull: C took the old
    key, still naming the folder, for a tier-2 key and kept that label once
    the archive came, so it never sealed the current key to the member it had
    just granted, who lost the folder."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        machine.track_member_keys()
        machine.connect_another_device()
        admin = next(iter(machine.admins))
        member = next(u for u in machine._active_members() if u not in machine.admins)
        folder = sorted(machine.granted[member])[0]
        machine.second_admin_revokes(_Scripted(admin=admin, member=member), None)
        machine.track_member_keys()
        machine.pull(_Scripted(device="B"), None)
        machine.push(_Scripted(device="B"), None)
        machine.track_member_keys()
        machine._grant("C", admin, folder, "read")
        assert folder in machine.granted[admin], machine._trace()
        machine.track_member_keys()
        machine.server_withholds(_Scripted(device="C"), "dek_archive")
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_rekey_of_a_folder_deleted_here(loopback_server, monkeypatch):
    """Review e443cbc #438 (7), seed 858585 (second admin): A deletes a folder
    shared with a member while B renames it; A's delete comes back a conflict.
    The second admin revokes the member, so A re-keys the folder. The rebase
    skipped the folder deleted here, so the batch went out at the old base and
    every push of A failed as 'Atomic re-key batch conflict'."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        machine.track_member_keys()
        (admin,) = machine._second_admins()
        member = next(u for u in machine._active_members() if u not in machine.admins and machine.granted[u])
        folder = sorted(machine.granted[member])[0]
        machine.delete_folder(_Scripted(device="A", folder=folder))
        machine.rename_folder(_Scripted(device="B", folder=folder))
        machine.push(_Scripted(device="B"), None)
        machine.push(_Scripted(device="A"), None)
        assert "conflicts 1" in machine.log[-1], machine._trace()
        # Since S6.1 the second admin revokes through a handover, which A
        # refuses with its conflict open; A, whose re-key the seed is about,
        # revokes itself.
        machine.second_admin_revokes(_Scripted(admin=admin, member=member), None)
        assert member not in machine.revoked and "refused" in machine.log[-1], machine._trace()
        machine.revoke(_Scripted(device="A", member=member), None)
        assert member in machine.revoked, machine._trace()
        machine.push(_Scripted(device="A"), None)
        assert "re-key batch conflict" not in machine._trace(), machine._trace()
        a = machine.devices["A"].client
        assert not rekey_batch(machine.devices["A"].vault.db), machine._trace()
        # The delete made here is not lost: it is a conflict with B's rename.
        assert folder in {c["id"] for c in a.get_pull_conflicts()}, machine._trace()
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_folder_back_on_the_key_of_a_withdrawn_grant(loopback_server, monkeypatch):
    """R16-Z SM24a (gate 21 on f963cb2, second admin): B deletes a folder
    shared with a member and tombstone GC collects it; A, not pulled, renames
    it, so its full resync keeps the folder and sends it back on its key. A
    new device C holds A's grant to the member but no folder: when the second
    admin revokes the member, C withdraws the envelope with nothing to re-key.
    A's pull applied the withdrawal and forgot the member knew the key, its
    re-key found nothing, and the revoked member could read the folder again."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        machine.track_member_keys()
        (admin,) = machine._second_admins()
        member = next(u for u in machine._active_members() if u not in machine.admins and machine.granted[u])
        folder = sorted(machine.granted[member])[0]
        machine.delete_folder(_Scripted(device="B", folder=folder))
        machine.push(_Scripted(device="B"), None)
        machine.gc_tombstones()
        assert folder in machine.collected, machine._trace()
        machine.rename_folder(_Scripted(device="A", folder=folder))
        machine.connect_another_device()
        machine.track_member_keys()
        # Since S6.1 the second admin revokes through A's handover, which
        # wants A in step.
        # R11-P0-4: the 410 pulls from 0, no full resync; A's unsent rename is
        # work the server never had, so it stays and is sent (it was set
        # aside in the saved copy before).
        machine.pull(_Scripted(device="A"), None)
        assert "A" not in machine.resync_due, machine._trace()
        assert machine.devices["A"].vault.db.fetchone(
            "SELECT 1 FROM nodes WHERE id = ? AND is_deleted = 0", (folder,)), machine._trace()
        machine.push(_Scripted(device="A"), None)
        machine.track_member_keys()
        # The second admin's revocation that follows waits for good on the
        # folder the log still names (docs/ZNAME_OBMEDZENIA.md).
    finally:
        machine.teardown()


def test_sync_state_machine_full_resync_keeps_a_name_the_rekey_moved_on(loopback_server, monkeypatch):
    """R16-Z SM25b (gate 22 on 8914bac, second admin): A renames a subfolder
    of a folder it shared, unsent; B revokes the member and re-keys the folder;
    A's full resync keeps the unsent name, sealed with the folder's old key,
    and takes the folder's new key. A pull seals such items again under the
    current key; the full resync did not, and A's next rename of the
    subfolder raised CryptoError (its name no longer opened)."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        db = machine.devices["A"].vault.db
        sub = db.fetchone(
            "SELECT id, parent_id FROM nodes WHERE is_deleted = 0 AND parent_id IN "
            "(SELECT id FROM nodes WHERE parent_id IS NOT NULL)"
        )
        machine.invite_member(_Scripted(device="A"))
        member = machine._active_members()[-1]
        machine._grant("A", member, sub["parent_id"], "write")
        machine.pull(_Scripted(device="B"), None)
        machine.rename_folder(_Scripted(device="A", folder=sub["id"]))
        machine.rename_folder(_Scripted(device="A", folder=sub["id"]))
        machine.revoke(_Scripted(device="B", member=member), None)
        assert member in machine.revoked, machine._trace()
        machine.full_resync(_Scripted(device="A"))
        # RC1 #528 rule (b): the unsent names went to the saved copy.
        assert "A: full resync" in machine.log[-2:], machine._trace()
        machine.rename_folder(_Scripted(device="A", folder=sub["id"]))
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_withheld_keys_after_a_revocation(loopback_server, monkeypatch):
    """Run on S4a (reproduce_failure AXicY3BkcBR11HNUZHAEQxBicFQFsZlAhA5YFABcKASH):
    A grants a folder to a member, a new device C revokes the member (re-keys
    the folder), and the server leaves every key out of A's next pull. The
    pull crashed on commit with FOREIGN KEY constraint failed."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        folder = sorted(machine._folders("A"))[0]
        machine.grant(_Scripted(device="A", member=member, folder=folder), "read")
        machine.connect_another_device()
        machine.revoke(_Scripted(device="C", member=member), None)
        machine.server_withholds(_Scripted(device="A"), "dek")
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_withheld_keys_after_a_lost_rekey_reply(loopback_server, monkeypatch):
    """Nightly run on 782dde8 (seed 331791379353857271750628859435997544833):
    B's re-key after a revocation landed with its reply lost, and the server
    left the batch's new keys out of B's next pull while sending the copies
    sealed with them. Back clean, the copies were not collected again, and
    every push of B stopped as 'Atomic re-key batch is missing 2 local
    object(s)'."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        db = machine.devices["A"].vault.db
        top = db.fetchone(
            "SELECT id FROM nodes WHERE parent_id = (SELECT id FROM nodes WHERE parent_id IS NULL) "
            "AND id IN (SELECT parent_id FROM nodes) AND is_deleted = 0"
        )["id"]
        sub = db.fetchone("SELECT id FROM nodes WHERE parent_id = ?", (top,))["id"]
        entry = db.fetchone("SELECT id FROM entries WHERE node_id = ? ORDER BY id", (top,))["id"]
        member = machine._active_members()[0]
        machine.grant(_Scripted(device="A", member=member, folder=top), "read")
        machine.rotate_identity(_Scripted(device="B"), None)
        machine.server_lies_into_full_resync(_Scripted(device="B"), "check_token", False)
        machine.move_entry(_Scripted(device="A", entry=entry, target=sub))
        machine.server_makes_up_a_member(_Scripted(device="A", folder=top, eve_writes=None))
        machine.member_sync(_Scripted(member=member))
        machine.move_entry(_Scripted(device="B", entry=entry, target=sub))
        # revoke_member pulls first (b18d7ac): the batch's new key came right
        # after B's checkpoint, and withheld it left a reply at that very
        # checkpoint with new copies, which B rightly refuses. In the seed A's
        # writes lay between; A's new folder lands right after that pull.
        client = machine.devices["B"].client
        real_pull = client.pull

        def pull_then_a_writes(*args, **kwargs):
            client.pull = real_pull
            result = real_pull(*args, **kwargs)
            machine.create_folder(_Scripted(device="A", parent="ROOT"))
            machine.push(_Scripted(device="A"), None)
            return result

        client.pull = pull_then_a_writes
        machine.revoke(_Scripted(device="B", member=member), "after")
        assert client.pull == real_pull, machine._trace()
        # Since S6.1 an invitation syncs on the log; made before, its pull
        # brought the batch's keys and the server had none to withhold. It
        # comes once B is back in step.
        machine.server_withholds(_Scripted(device="B"), "dek")
        assert "withholds" in machine.log[-1] and "accepted" in machine.log[-1], machine._trace()
        machine._settle(lambda _obj: "server")
        machine.invite_member(_Scripted(device="B"))
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_pending_rekey_copy_moved_out_here(loopback_server, monkeypatch):
    """Nightly run on c78fd19: A's re-key after a revocation stayed pending, B
    deleted an entry of the re-keyed folder, and A moved its copy into a
    subfolder under another key. The rebase only looked inside the re-keyed
    folders, so the batch kept its stale copy of that entry and every push of
    A stopped as 'Atomic re-key batch conflict'."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        db = machine.devices["A"].vault.db
        top = db.fetchone(
            "SELECT id FROM nodes WHERE parent_id = (SELECT id FROM nodes WHERE parent_id IS NULL) "
            "AND id IN (SELECT parent_id FROM nodes) AND is_deleted = 0"
        )["id"]
        sub = db.fetchone("SELECT id FROM nodes WHERE parent_id = ?", (top,))["id"]
        entry = db.fetchone("SELECT id FROM entries WHERE node_id = ? ORDER BY id", (top,))["id"]
        member = machine._active_members()[-1]
        machine.revoke(_Scripted(device="A", member=member), "before")
        assert "RekeyPending" in machine.log[-2], machine._trace()
        machine.concurrent_change(_Scripted(**{
            "devices": ["B", "A"], "object": entry, "B op": "delete", "A op": "move", "target": sub,
        }), True)
        machine.push(_Scripted(device="A"), None)
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_keep_server_after_a_move_away_and_back(loopback_server, monkeypatch):
    """Nightly second-admin run on c78fd19: B re-sealed an entry (there an
    identity rotation), A moved it into a subfolder and back, kept the server copy of
    the conflict, and B then deleted the folder. A's moves equalled the server
    copy by state and the model counted them as kept, so B's later delete
    looked like a change of A lost without a conflict."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        db = machine.devices["A"].vault.db
        top = db.fetchone(
            "SELECT id FROM nodes WHERE parent_id = (SELECT id FROM nodes WHERE parent_id IS NULL) "
            "AND id IN (SELECT parent_id FROM nodes) AND is_deleted = 0"
        )["id"]
        sub = db.fetchone("SELECT id FROM nodes WHERE parent_id = ?", (top,))["id"]
        entry = db.fetchone("SELECT id FROM entries WHERE node_id = ? ORDER BY id", (top,))["id"]
        # A newer server copy in the same state (name, folder): B re-seals it.
        machine._local("B", f"re-seal {entry}", lambda v: v.update_entry(
            entry, fields=[{"key": "password", "value": "re-sealed", "sensitive": True}]
        ))
        machine.push(_Scripted(device="B"), None)
        machine.move_entry(_Scripted(device="A", entry=entry, target=sub))
        machine.move_entry(_Scripted(device="A", entry=entry, target=top))
        machine.push(_Scripted(device="A"), None)
        machine.pull(_Scripted(device="A"), None)
        assert entry in {c["id"] for c in machine.devices["A"].client.get_pull_conflicts()}, (
            machine._trace()
        )
        machine.resolve_conflicts(_Scripted(device="A", keep="server"))
        machine.delete_folder(_Scripted(device="B", folder=top))
        machine.push(_Scripted(device="B"), None)
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_keep_server_after_moving_on_into_its_folder(loopback_server, monkeypatch):
    """R16-Z SM23a (gate 20 on c18a908): B moved an entry into a subfolder, A
    moved it elsewhere and on into that subfolder, unsent, and C's next pull
    credited the server copy with A's moves (the same state). A kept the server
    copy of the conflict and B edited the entry on: nothing of A's was lost,
    yet A's first move looked lost without a conflict."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        db = machine.devices["A"].vault.db
        top = db.fetchone(
            "SELECT id FROM nodes WHERE parent_id = (SELECT id FROM nodes WHERE parent_id IS NULL) "
            "AND id IN (SELECT parent_id FROM nodes) AND is_deleted = 0"
        )["id"]
        sub = db.fetchone("SELECT id FROM nodes WHERE parent_id = ?", (top,))["id"]
        entry = db.fetchone("SELECT id FROM entries WHERE node_id = ? ORDER BY id", (top,))["id"]
        machine.connect_another_device()
        machine.move_entry(_Scripted(device="B", entry=entry, target=sub))
        machine.push(_Scripted(device="B"), None)
        machine.create_folder(_Scripted(device="A", parent="ROOT"))
        away = next(f for f in machine._folders("A") if f not in (top, sub))
        machine.move_entry(_Scripted(device="A", entry=entry, target=away))
        machine.move_entry(_Scripted(device="A", entry=entry, target=sub))
        machine.pull(_Scripted(device="C"), None)  # B does not pull: it edits on its own move
        machine.push(_Scripted(device="A"), None)
        machine.pull(_Scripted(device="A"), None)
        assert entry in {c["id"] for c in machine.devices["A"].client.get_pull_conflicts()}, (
            machine._trace()
        )
        machine.resolve_conflicts(_Scripted(device="A", keep="server"))
        machine.edit_entry(_Scripted(device="B", entry=entry))
        machine.push(_Scripted(device="B"), None)
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_pulled_version_the_restore_lost(loopback_server, monkeypatch):
    """Nightly stateful-deep run on adc393a: A moved an entry twice, C pulled
    the second move, and the server was restored from a backup before both.
    B then changed the entry on top of the backup. C's full resync kept its
    higher version and took B's copy for its base, so C's push replaced B's
    change without a conflict: B's copy was committed after C's version."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        db = machine.devices["A"].vault.db
        top = db.fetchone(
            "SELECT id FROM nodes WHERE parent_id = (SELECT id FROM nodes WHERE parent_id IS NULL) "
            "AND id IN (SELECT parent_id FROM nodes) AND is_deleted = 0"
        )["id"]
        sub = db.fetchone("SELECT id FROM nodes WHERE parent_id = ?", (top,))["id"]
        entry = db.fetchone("SELECT id FROM entries WHERE node_id = ? ORDER BY id", (top,))["id"]
        machine.server_backup()
        machine.move_entry(_Scripted(device="A", entry=entry, target=sub))
        machine.push(_Scripted(device="A"), None)
        machine.move_entry(_Scripted(device="A", entry=entry, target=top))
        machine.push(_Scripted(device="A"), None)
        machine.connect_another_device()
        machine.server_restore()
        machine.edit_entry(_Scripted(device="B", entry=entry))
        machine.push(_Scripted(device="B"), None)
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.skipif(not NODE, reason="the web tab needs Node >= 24.7")
def test_sync_state_machine_edit_after_a_pull_with_nothing_withheld(loopback_server, monkeypatch):
    """Nightly run on c78fd19: the web client's edit landed with its reply lost,
    B pulled it in a 'withhold' step that found nothing to hold back, then
    edited it. The step returned without learning what B pulled, and the
    settle took B's edit for one that lost the web client's change."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        db = machine.devices["A"].vault.db
        top = db.fetchone(
            "SELECT id FROM nodes WHERE parent_id = (SELECT id FROM nodes WHERE parent_id IS NULL) "
            "AND id IN (SELECT parent_id FROM nodes) AND is_deleted = 0"
        )["id"]
        entry = db.fetchone("SELECT id FROM entries WHERE node_id = ? ORDER BY id", (top,))["id"]
        machine.open_web_tab()
        machine.web_edit_entry(_Scripted(entry=entry), "after")
        machine.web_refresh(None)
        machine.server_withholds(_Scripted(device="B"), "envelope")
        assert "had no envelope" in machine.log[-1], machine._trace()
        machine.edit_entry(_Scripted(device="B", entry=entry))
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_second_admin(loopback_server):
    SecondAdminMachine.server = loopback_server
    run_state_machine_as_test(
        SecondAdminMachine,
        settings=settings(
            max_examples=DEEP or 6,
            stateful_step_count=25,
            deadline=None,
            derandomize=not DEEP,
            database=None,
            suppress_health_check=list(HealthCheck),
            print_blob=True,
        ),
    )


@pytest.mark.skipif(not NODE, reason="the web tab needs Node >= 24.7")
@pytest.mark.parametrize("how", ["granted", "created", "moved"])
def test_sync_state_machine_team_folder_with_a_folder_key_below(loopback_server, monkeypatch, how):
    """Review e443cbc R15, goal #429 (TeamLogMachine, first counterexample): a
    folder with a key of its own below a team folder, a key the log does not
    know. Every client refuses what it seals ('sealed with a key the team log
    does not know'), so the admin's own items there were gone on the web and a
    new device, and one written there later never left the desktop. It got
    there when a grant made the folder above a team folder ('granted'; the
    founding over an earlier share did too, gone with ROOT_CAUSE_PLAN S6), when the desktop gave a new folder in a team folder
    a key of its own ('created'), and when a folder with its own key moved into
    one ('moved')."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        top = machine._folders("A")[0]
        machine._grant("A", member, top, "read")
        machine.track_member_keys()  # an invariant: Hypothesis runs it between steps
        if how in ("created", "moved"):
            machine._settle(lambda _obj: "server")
            name, entry = machine._token("F"), machine._token("E")
            parent, before = (top if how == "created" else None), set(machine._folders("A"))
            machine._local("A", f"create folder {name} under {parent}", lambda v: v.create_node(name, parent))
            (folder,) = set(machine._folders("A")) - before
            machine._local("A", f"create entry {entry} in {folder}", lambda v: v.create_entry(
                folder, entry, [{"key": "password", "value": entry, "sensitive": True}]))
            if how == "moved":
                machine._settle(lambda _obj: "server")
                machine._local("A", f"move {folder} under {top}", lambda v: v.move_node(folder, top))
        machine.open_web_tab()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.skipif(not NODE, reason="the web tab needs Node >= 24.7")
@pytest.mark.parametrize("who", ["desktop", "web"])
def test_sync_state_machine_team_trash_and_history_after_a_rekey(loopback_server, monkeypatch, who):
    """Review e443cbc R15, goal #429 (TeamLogMachine): an entry of a team
    folder deleted (on this desktop or on the web), and another edited, before
    a revocation re-keyed the folder. The trash and the entry history keep
    what was sealed under the folder's earlier key; the desktop opened it only
    for a key the log names current (may_hold_key), so the admin's own deleted
    entry read '(unreadable here)' and could not be restored, and the earlier
    version could not be read. Design §4.3.3: an old key reads history."""
    from sezam.vault import trash

    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        top = machine._folders("A")[0]
        snap = snapshot(machine.devices["A"].vault)
        gone, edited = [e for e in machine._entries("A") if snap[e][2] == top][:2]
        machine._grant("A", member, top, "read")
        machine._member_sync(member)
        machine.track_member_keys()
        machine.edit_entry(_Scripted(device="A", entry=edited))
        if who == "web":
            machine.open_web_tab()
            machine.web_delete_entry(_Scripted(entry=gone), None)
        else:
            machine.delete_entry(_Scripted(device="A", entry=gone))
        machine._settle(lambda _obj: "server")
        machine.revoke(_Scripted(device="A", member=member), None)
        machine._settle(lambda _obj: "server")

        vault = machine.devices["A"].vault
        listed = {item["id"]: item["name"] for item in trash.list_trash(vault)}
        assert listed.get(gone) == snap[gone][1], listed
        version = trash.list_history(vault, edited)[-1]
        assert trash.read_history(vault, edited, version["id"])
        machine._local("A", f"restore {gone} from the trash", lambda v: trash.restore_entry(v, gone))
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.skipif(not NODE, reason="the web tab needs Node >= 24.7")
def test_sync_state_machine_web_retry_after_a_rekey_elsewhere(loopback_server, monkeypatch):
    """R16-Z SM17 (deep run on 6e958f6, TeamLogMachine): a folder made on the
    web stayed queued in a team folder; the admin's desktop then lowered a
    member there from write to read and re-keyed the folder. Retry checked
    the queued folder against the log of the page's last pull, where the
    folder still waited for that re-key: it threw 'folder waits for a re-key'
    before its own pull, so no Retry ever sent it. The desktop's push reads
    the server's log again; the page's Retry does too."""
    from sezam.vault.team_log_local import local_team_state

    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        top = machine._folders("A")[0]
        machine._grant("A", member, top, "write")
        machine._member_sync(member)
        machine.track_member_keys()
        machine.open_web_tab()
        machine.web_create_folder(_Scripted(parent=top), "before")
        queued = set(machine.web_view["dirty"])
        assert queued, machine._trace()
        machine._grant("A", member, top, "read")  # write -> read: the folder waits for a re-key
        machine.web_refresh(None)  # the page's log: the folder waits
        machine.push(_Scripted(device="A"), None)  # 'sezam push' makes it
        assert not teamlog.is_stale(local_team_state(machine.devices["A"].vault.db), top), machine._trace()
        machine._web_settle()  # the banner's Retry, no pull since the re-key
        unsent = set(machine.web_view["dirty"]) | set(machine.web_view["conflicts"])
        assert not queued & unsent, f"{sorted(queued & unsent)} still queued\n" + machine._trace()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.skipif(not NODE, reason="the web tab needs Node >= 24.7")
@pytest.mark.parametrize("who", ["the desktop's push", "the page"])
def test_sync_state_machine_web_write_while_a_removal_waits_for_its_rekey(loopback_server, monkeypatch, who):
    """R16-N26 (nightly stateful-deep 45806253109 on ec6213d, TeamLogMachine):
    A removed a member; the folder's re-key stayed queued on A's desktop
    (RekeyPending). The page then renamed the folder: it refuses ('folder
    waits for a re-key') and sends nothing, as the server's push rule does.
    Once A's push sends the re-key, the same rename goes out. I12: the admin's
    page makes that re-key too, so here its own does not get through at first;
    when it does, the rename goes out and A's push settles on the page's key."""
    lost = {"method": "POST", "path": "/api/sync", "mode": "before"}
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        top = machine._folders("A")[0]
        machine._grant("A", member, top, "write")
        machine._member_sync(member)
        machine.track_member_keys()
        machine.open_web_tab()
        machine.revoke(_Scripted(device="A", member=member), "before")
        assert "RekeyPending" in machine.log[-2], machine._trace()
        machine._web_pulled(machine._web_do("refresh", "refresh", confirm=True, fail=lost))
        below = next(f for f, s in machine._web_snap(machine.web_view).items() if s[2] == top)
        machine.web_rename_folder(_Scripted(folder=below), "before")  # sealed with the team folder's key
        assert "folder waits for a re-key" in machine.log[-1], machine._trace()
        if who != "the page":
            machine.push(_Scripted(device="A"), None)
        machine.web_refresh(None)
        machine.web_rename_folder(_Scripted(folder=below), None)
        assert machine.log[-1].count(" -> ") == 1, machine._trace()  # 'rename folder X -> F..', no error
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.skipif(not NODE, reason="the web tab needs Node >= 24.7")
def test_sync_state_machine_web_retry_of_a_lost_tombstone_after_a_rekey(loopback_server, monkeypatch):
    """R16-N1 (nightly stateful-deep 45604036980 on d441587, SecondAdminMachine):
    A deleted a shared folder; the page pulled the tombstones; the server was
    restored from a backup taken before, so the page queued them again
    (requeueWritesTheServerLost). A tombstone keeps the blob of the version
    below it. B, which never saw the delete, removed the member and re-keyed
    the folder. Retry opened every queued item to seal it under the new key,
    tombstones too, at the tombstone's version: 'ciphertext cannot be
    decrypted using that key', and nothing in the queue left. The desktop and
    the phone send a tombstone as it is (the trash keeps the old key)."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        folder = machine._folders("A")[0]
        member = next(u for u in machine._active_members() if machine.write_granted[u] or machine.granted[u])
        machine.pull(_Scripted(device="B"), None)
        machine.server_backup()
        machine.delete_folder(_Scripted(device="A", folder=folder))
        machine.push(_Scripted(device="A"), None)
        machine.open_web_tab()
        machine.server_restore()
        machine.web_refresh(None)  # the restore accepted
        # RC1 #528 rule (b): the page takes the server's state, queues nothing again.
        assert not machine.web_view["dirty"], machine._trace()
        machine.revoke(_Scripted(device="B", member=member), None)
        machine.web_refresh(None)  # the re-key pulled
        machine._web_settle()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.parametrize("then", ["push", "invite"])
def test_sync_state_machine_team_log_pinned_by_the_account_keys(loopback_server, monkeypatch, then):
    """Review e443cbc R15, goal #429 (TeamLogMachine): the admin's second
    desktop B has not pulled since the log was founded when A rotates the
    identity. B takes the account keys over, and with them the log's anchor
    (import_account_anchor), but not the log: every push and invitation then
    stopped with 'not downloaded yet; pull it first'. The log is fetched."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.rotate_identity(_Scripted(device="A"), None)
        machine._push("A")
        if then == "push":
            machine.rename_folder(_Scripted(device="B", folder=machine._folders("B")[0]))
            machine._push("B")
        else:
            machine._take_over_account_keys("B", abandon=False)
            machine._invite_member("B")
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_team_write_before_the_pinned_log_is_pulled(loopback_server, monkeypatch):
    """R16-Z SM23c (gate 20, team_log): the founder's device holds the log's
    pin (here 'team-log confirm-founder' before the first pull) but not the
    log. A delete in a team folder was refused (INV-5) telling the founder's
    own device to compare the founder's fingerprint and run 'team-log
    confirm-founder' - done already, no way out (INV-7). It says to pull;
    after the pull the write goes."""
    from sezam.vault.team_log_local import local_team_state
    from sezam.vault.team_log_state import CONFIRMED_GENESIS_META

    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        folder = machine._folders("A")[0]
        vault = machine.devices["B"].vault
        # The client's takeover alone: the model's pulls after it (review 13).
        machine.devices["B"].client.adopt_rotated_key_material(vault, machine._account_password())
        assert local_team_state(vault.db) is None
        vault.db.set_meta(CONFIRMED_GENESIS_META, local_team_state(machine.devices["A"].vault.db).genesis_hash)
        entry = vault.db.fetchone("SELECT id FROM entries WHERE node_id = ? AND is_deleted = 0", (folder,))["id"]
        with pytest.raises(RuntimeError, match="not downloaded yet; pull it first"):
            vault.delete_entry(entry)
        machine._pull("B")
        machine.delete_entry(_Scripted(device="B", entry=entry))
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_team_device_joins_while_the_pinned_log_is_lost(loopback_server, monkeypatch):
    """Review e443cbc R15, goal #429 (TeamLogMachine, randomized run): A's
    identity rotation published the log's anchor with the account keys, then
    the server lost the log. A new desktop C connects: its connect pull is
    refused (the pinned log is not there) and C pushed its own pristine root;
    the pull after it kept that second root, shown as a folder 'Root' no
    device wrote. Nothing goes out before the first pull took the tree."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.rotate_identity(_Scripted(device="A"), None)
        machine._push("A")
        machine.operator_loses_the_log()
        machine._add_device("C")
        machine._settle(lambda _obj: "server")
        def roots(device):
            return sorted(tuple(r) for r in machine.devices[device].vault.db.fetchall(
                "SELECT id, is_deleted FROM nodes WHERE parent_id IS NULL"))

        assert roots("C") == roots("A"), (roots("C"), roots("A"), machine._trace())
    finally:
        machine.teardown()


def test_sync_state_machine_team_rekey_superseded_by_another_device(loopback_server, monkeypatch):
    """Review e443cbc R15, goal #429 (TeamLogMachine, randomized run): B
    revoked a member and its re-key push failed (the batch stays pending);
    A's next sync finished the queued revocation and re-keyed the folder in
    the log first. B's push then built its batch's folder.key onto the old
    key, the log refused it (folder_key_moved) before the server saw it, and
    every sync failed naming 'sezam abandon-rekey'. The superseded batch is
    dropped as for the server's batch conflict."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        folder = machine._folders("A")[0]
        machine._grant("A", member, folder, "read")
        assert machine.log[-1].startswith("A: grant "), machine._trace()
        machine._settle(lambda _obj: "server")
        machine.revoke(_Scripted(device="B", member=member), "before")
        assert rekey_batch(machine.devices["B"].vault.db), machine._trace()
        machine._push("A")
        machine._pull("A")
        machine._settle(lambda _obj: "server")
        assert not rekey_batch(machine.devices["B"].vault.db), machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_admin_resends_a_rotation_the_server_lost(loopback_server, monkeypatch):
    """Review e443cbc R15, goal #442 (derandomized TeamLogMachine run): the
    admin's desktop A, which sealed a member's envelope, rotated the identity;
    the server went back to a backup from before it and got the log's
    member.keys back. Until A sends the rotation again its session may only
    pull and push that rotation, but 'sezam push' first listed the users for
    the revocation queue: 403 'Scoped JWT (key_rotation)' on every push, so
    the rotation never went out again. The queue waits for the key change."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        member = machine._active_members()[0]
        machine._grant("A", member, machine._folders("A")[0], "read")
        machine._settle(lambda _obj: "server")
        machine.server_backup()
        machine.rotate_identity(_Scripted(device="A"), None)
        machine._push("A")
        machine.track_member_keys()
        machine.server_restore()
        machine._push("A")
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_team_restore_from_before_two_rotations(loopback_server, monkeypatch):
    """Review e443cbc R15, goal #429 (TeamLogMachine, randomized run): the
    admin's desktop B rotated the account's identity, A took the keys over and
    rotated again, then the server went back to a backup from before both.
    Until A sends its rotation again, the server signs the account in with
    the backup's key, which the put-back log retired: B and the page are
    refused (identity_key_retired) and a member cannot check the admin's
    earlier objects ('invalid signature'). That is fail-closed, not a
    lock-out: the machine took it for a failure; they wait for A
    (_rotation_the_log_waits_for), and A's next push lets every device on."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        machine._appoint(machine._member_desktops()[0])
        machine.rotate_identity(_Scripted(device="B"), "before")
        machine.server_backup()
        machine._push("B")
        machine.track_member_keys()
        for user_id in machine._member_desktops():
            machine._member_sync(user_id)
        machine._push("A")
        machine._pull("A")
        machine.rotate_identity(_Scripted(device="A"), None)
        machine._push("A")
        machine.server_restore()
        machine._settle(lambda _obj: "server")
        admin = machine.devices["A"].vault
        account = next(u for u in machine.db._storage["users"] if u["id"] == admin.db.get_meta("user_id"))
        assert bytes(account["signing_pk"]) == admin.keypair.signing_pk, machine._trace()
        assert machine.devices["B"].vault.keypair.signing_pk == admin.keypair.signing_pk, machine._trace()
        assert not machine._waiting_members(), machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_founder_takes_over_a_rotation_made_without_the_log(
    loopback_server, monkeypatch,
):
    """Review e443cbc R15, goal #429 (TeamLogMachine, randomized run): the
    server lost the log; the admin's second desktop B, which never held it,
    rotates the account's identity, so no member.keys links the new keys to
    the founder's. A, which holds the log, takes the keys over: its log names
    keys the account no longer has, and every pull and push stopped with
    'founder is not confirmed'. A held both keys at the take-over; it proves
    the link (member.keys) once the log is back."""
    from sezam.vault.team_log_local import local_team_state

    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.operator_loses_the_log()
        machine.rotate_identity(_Scripted(device="B"), None)
        machine._push("B")
        machine._push("A")
        member = machine._active_members()[0]
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        machine._grant("A", member, machine._folders("A")[0], "read")
        assert machine.log[-1].startswith("A: grant "), machine._trace()
        machine._settle(lambda _obj: "server")
        vault = machine.devices["A"].vault
        state = local_team_state(vault.db)
        admin = vault.db.get_meta("user_id")
        assert state.members[admin].signing_pk == vault.keypair.signing_pk.hex(), machine._trace()
        assert machine._server_log(), machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_founder_takes_over_an_org_recovery_without_the_anchor(
    loopback_server, monkeypatch,
):
    """Review e443cbc R15, goal #429 (TeamLogMachine, randomized run): the
    founder's desktop A rotates its identity and the push fails before it is
    sent. The admin's second desktop B runs the org recovery with two shares;
    the account keys it sends carry no team anchor (the recovered password
    never had one). A took the change over and refused it ('missing this
    device's authenticated anchor'): every push of A wanted a full resync.
    A keeps the anchor it holds when the server's KEK is one this account
    left without it."""
    from sezam.vault.team_log_local import local_team_state

    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.rotate_identity(_Scripted(device="A"), "before")
        machine.setup_org_recovery(_Scripted(device="B"))
        assert machine._org_recovery_usable(), machine._trace()
        machine._org_recovery(None)
        machine._push("A")
        assert not [line for line in machine.log if "authenticated anchor" in line], machine._trace()
        machine._settle(lambda _obj: "server")
        vault = machine.devices["A"].vault
        state = local_team_state(vault.db)
        admin = vault.db.get_meta("user_id")
        assert state.members[admin].signing_pk == vault.keypair.signing_pk.hex(), machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_founder_takes_over_a_rotation_while_its_own_waits(
    loopback_server, monkeypatch,
):
    """R16-Z SM23d (gate 20, team_log): the founder's desktop A rotated its
    identity and the push failed before it was sent; B's rotation landed and
    its reply was lost; the server then lost the log. A took B's keys over
    holding the old ones only in its pending rotation, so it kept no link:
    the log it put back named keys the account no longer signs in with
    (refused), and every pull and full resync of A stopped with 'differs from
    the independently confirmed genesis', which offers to forget the pin."""
    from sezam.vault.team_log_local import local_team_state

    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.rotate_identity(_Scripted(device="A"), "before")
        machine.rotate_identity(_Scripted(device="B"), "after")
        machine.operator_loses_the_log()
        machine.full_resync(_Scripted(device="A"))
        assert not [line for line in machine.log if "TeamLogMismatch" in line], machine._trace()
        assert machine._server_log(), machine._trace()
        machine._settle(lambda _obj: "server")
        vault = machine.devices["A"].vault
        state = local_team_state(vault.db)
        admin = vault.db.get_meta("user_id")
        assert state.members[admin].signing_pk == vault.keypair.signing_pk.hex(), machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_grant_whose_reply_was_lost_before_a_revocation(
    loopback_server, monkeypatch,
):
    """Review e443cbc R15, goal #429 (TeamLogMachine, randomized run): A
    grants a folder to a member and the push reply is lost (the server has
    the envelope). B, which has not pulled it, revokes the member and
    re-keys the folder; its re-key withdraws only the envelopes B holds. A's
    pull ignored its own envelope as refused by the log, and A queued no
    withdrawal (the log had replaced the key): the revoked member kept a live
    envelope on the server for good."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine._pull("B")
        first, second = machine._folders("A")[:2]
        machine._grant("B", member, first, "write")
        machine._grant("A", member, second, "write")
        assert machine.log[-1].startswith("A: grant "), machine._trace()
        machine.revoke(_Scripted(device="B", member=member), None)
        assert machine.log[-2].endswith("re-keyed 2"), machine._trace()

        machine._settle(lambda _obj: "server")
        machine._check_members()
    finally:
        machine.teardown()


def test_sync_state_machine_team_write_lowered_to_read(loopback_server, monkeypatch):
    """Review e443cbc R15, goal #429 (TeamLogMachine, randomized run): A
    grants a member write, B lowers it to read. The log marks the folder's
    key stale (the member knew it with write) and refuses every new write
    there until a re-key, which no device made: A's new item waited for good
    and the sync never settled. An admin's push re-keys it; the member keeps
    read access."""
    from sezam.vault.team_log_local import local_team_state

    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        folder = machine._folders("A")[0]
        machine.track_member_keys()
        machine._grant("A", member, folder, "write")
        machine._pull("B")
        machine._grant("B", member, folder, "read")
        assert machine.log[-1].startswith("B: grant "), machine._trace()
        machine.create_entry(_Scripted(device="A", folder=folder))
        machine._settle(lambda _obj: "server")
        state = local_team_state(machine.devices["A"].vault.db)
        assert not state.stale.get(folder), machine._trace()
        assert state.access[folder][member] == "read", machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_change_queued_before_a_rotation_taken_over(loopback_server, monkeypatch):
    """Review e443cbc R15, goal #429 (TeamLogMachine): the admin's desktop C,
    connected after the founding, revokes a member while A's identity
    rotation is on the server and C has neither the new keys nor the log
    records naming them: the removal stays queued (RekeyPending). C's push
    takes the keys over; the queued member.remove, checked against C's log
    (still naming the old key) and signed with the new one, failed as
    bad_signature and was set aside for good: the member stayed in the log."""
    from sezam.vault.team_log_local import local_team_state, set_aside_changes

    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine._add_device("C")
        machine.rotate_identity(_Scripted(device="A"), None)
        machine._push("A")
        machine.revoke(_Scripted(device="C", member=member), None)
        assert "RekeyPending" in machine.log[-2], machine._trace()
        machine._settle(lambda _obj: "server")
        vault = machine.devices["C"].vault
        assert not set_aside_changes(vault.db), set_aside_changes(vault.db)
        state = local_team_state(vault.db)
        assert not state.members[member].active, machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_grant_while_own_rotation_waits(loopback_server, monkeypatch):
    """Review e443cbc R15, goal #429 (TeamLogMachine, randomized run): the
    admin's desktop B rotates its identity and the push fails before it is
    sent. A grant on B then signed its log record with the new key while the
    log still named the old one (member.keys goes last): B's own replay
    refused it (bad_signature) and the grant crashed. It is signed with the
    key the log names, and the rotation follows it."""
    from sezam.vault.team_log_local import local_team_state

    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine._member_sync(member)
        machine.rotate_identity(_Scripted(device="B"), "before")
        machine.track_member_keys()
        folder = machine._folders("B")[0]
        machine._grant("B", member, folder, "read")
        assert machine.log[-1].startswith("B: grant "), machine._trace()
        machine._settle(lambda _obj: "server")
        state = local_team_state(machine.devices["A"].vault.db)
        admin = machine.devices["B"].vault.db.get_meta("user_id")
        assert state.members[admin].signing_pk == machine.devices["B"].vault.keypair.signing_pk.hex()
        assert state.access.get(folder, {}).get(member) == "read", machine._trace()
    finally:
        machine.teardown()


@pytest.mark.parametrize("rotated", [("A",), ("A", "B")])
def test_sync_state_machine_team_log_member_confirms_a_rotating_founder(loopback_server, monkeypatch, rotated):
    """Deep run (goal #429): a member invited while the founder's rotation had
    not reached the server confirmed the founder's new key, which the log did
    not hold, and stayed 'founder is not confirmed' for good after the other
    device's rotation won. As 'sezam team-log confirm-founder' does, the member
    trusts only a fingerprint linked to the genesis identity and asks again."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.rotate_identity(_Scripted(device="A"), "before")
        if rotated == ("A", "B"):
            machine.rotate_identity(_Scripted(device="B"), "before")
        machine.invite_member(_Scripted(device="A"))
        member = next(reversed(machine.members))
        if rotated == ("A",):
            machine.rotate_identity(_Scripted(device="B"), "before")
        else:
            # Neither device shows a key the log holds: refused, not trusted.
            assert member in machine.unconfirmed, machine._trace()
        machine._settle(lambda _obj: "server")
        assert member not in machine.unconfirmed and member not in machine.waiting, machine._trace()
        assert any(line.startswith(f"{machine.members[member].name}: sync ->") for line in machine.log), machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_log_subfolder_made_before_the_grant_was_pulled(loopback_server, monkeypatch):
    """Stateful run on ab915bc (goal #429): B made a subfolder, with a key of
    its own, in a folder A had just shared and B had not pulled the grant of.
    The grant logged only the subfolders A knew, so the subfolder's key never
    reached the log and every item put there later was refused ('sealed with
    a key the team log does not know') and stayed unpushed for good."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.create_folder(_Scripted(device="A", parent="ROOT"))
        machine.push(_Scripted(device="A"), None)
        machine.pull(_Scripted(device="B"), None)
        logged = machine.devices["A"].client.team_state().folders
        db = machine.devices["A"].vault.db
        folder = next(f for f in machine._folders("A") if f not in logged and db.fetchone(
            "SELECT 1 FROM nodes n JOIN deks d ON d.id = n.dek_id WHERE n.id = ? AND d.node_id = n.id", (f,)))
        machine._grant("A", machine._active_members()[0], folder, "write")
        assert folder in machine.devices["A"].client.team_state().folders, machine._trace()
        before = set(machine._folders("B"))
        machine.create_folder(_Scripted(device="B", parent=folder))
        sub = next(iter(set(machine._folders("B")) - before))
        assert machine.devices["B"].vault.db.fetchone(
            "SELECT 1 FROM deks WHERE node_id = ?", (sub,)), "the subfolder has no key of its own\n" + machine._trace()
        machine.push(_Scripted(device="B"), None)
        machine.pull(_Scripted(device="B"), None)
        machine.create_entry(_Scripted(device="B", folder=sub))
        machine.track_member_keys()  # the admin keys settle opens the member's envelopes with
        machine._settle(lambda _obj: "server")
        assert not any("sealed with a key the team log does not know" in line for line in machine.log), (
            machine._trace())
    finally:
        machine.teardown()


def test_sync_state_machine_team_log_under_attack(loopback_server, monkeypatch):
    """Capability run 430 (goal #429): every forgery a member can sign, sent
    to append and to restore, and every lie a server can tell about the log,
    with the log invariants after each step. Disabling one log rule on the
    server or in the clients (e.g. not_admin) turns this red."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()

    def check():
        machine.track_member_keys()
        machine.the_server_log_follows_the_rules()
        machine.every_device_holds_one_log()
        machine.an_envelope_goes_with_its_access()
        machine.a_waiting_member_has_a_way_out()

    try:
        member = machine._active_members()[0]
        machine._grant("A", member, machine._folders("A")[0], "read")
        machine._member_sync(member)
        check()
        for kind in TeamLogMachine.FORGERIES:
            for path in ("append", "restore"):
                before = machine._server_log()
                machine._post_forgery(teamlog.replay(before), before, member, kind, path)
                check()
        for lie in TeamLogMachine.LOG_LIES:
            for kind in TeamLogMachine.FORGERIES if lie == "forged record" else ("grant self",):
                for target in range(len(machine._log_vaults())):
                    machine.server_lies_about_the_log(_Scripted(target=target), lie, kind)
                    check()
        for lie in (None, "truncate", "drop a record", "reorder", "old head"):
            for target in range(len(machine._log_holders())):
                machine.user_forgets_the_pin(_Scripted(target=target), lie)
                check()
        machine.operator_loses_the_log()
        check()
        # Capability run 433: a member races the honest devices to the restore.
        for kind in TeamLogMachine.FORGERIES + TeamLogMachine.LOST_LOG_FORGERIES:
            for path in ("restore", "append"):
                machine.member_forges_a_restore_of_the_lost_log(_Scripted(forger=member), kind, path)
                check()
        lost = [line for line in machine.log if "onto the lost log -> " in line]
        assert len(lost) == 2 * len(TeamLogMachine.FORGERIES + TeamLogMachine.LOST_LOG_FORGERIES), machine._trace()
        machine._member_sync(member)
        check()
        machine._settle(lambda _obj: "server")
        check()
        assert machine._server_log(), "nobody put the lost team log back\n" + machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_log_hands_the_role_over_and_back(loopback_server, monkeypatch):
    """Review 8bc70f7 M1 (goal #417): A -> member -> A with a folder shared
    with the member and one that is not. Before, the first handover granted
    the member write to the second folder (red on ba79e6b at the check after
    that hop, %TEMP%\\r14_m1_sm_mid_red.log); the end-of-trip check alone
    missed it, the folder's grant was not yet in the log at the start."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine.create_folder(_Scripted(device="A", parent="ROOT"))
        machine.create_folder(_Scripted(device="A", parent="ROOT"))
        machine.push(_Scripted(device="A"), None)
        db = machine.devices["A"].vault.db
        own_key = [f for f in machine._folders("A") if db.fetchone(
            "SELECT 1 FROM nodes n JOIN deks d ON d.id = n.dek_id WHERE n.id = ? AND d.node_id = n.id", (f,))]
        machine._grant("A", member, own_key[0], "read")
        if len(machine._active_members()) < 2:
            machine._invite_member("A")
        other = next(u for u in machine._active_members() if u != member)
        machine._grant("A", other, own_key[1], "read")  # a team folder not shared with the member
        machine._member_sync(member)
        machine.yield_the_admin_role_and_take_it_back(_Scripted(member=member, device="A"), False, False)
        assert any(line.endswith("hands the admin role back") for line in machine.log), machine._trace()
        machine.track_member_keys()
        machine.the_server_log_follows_the_rules()
        machine.an_envelope_goes_with_its_access()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_team_log_handover_sends_a_delete_that_ages_out(loopback_server, monkeypatch):
    """R16-Z SM24b (gate 21 on f963cb2, team_log): A edits an entry and
    deletes it; the handover pushes both, tombstone GC collects the entry, and
    B, which edited it without seeing either, brings it back. The model did
    not credit the handover's push, so A's edit, gone with A's own delete,
    looked lost without a conflict."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        entry = sorted(machine._entries("A"))[0]
        machine.edit_entry(_Scripted(device="A", entry=entry))
        machine.delete_entry(_Scripted(device="A", entry=entry))
        machine.edit_entry(_Scripted(device="B", entry=entry))
        machine._member_sync(member)
        machine.yield_the_admin_role_and_take_it_back(_Scripted(member=member, device="A"), False, False)
        assert any(line.endswith("hands the admin role back") for line in machine.log), machine._trace()
        machine.gc_tombstones()
        assert entry in machine.collected, machine._trace()
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.parametrize("step", ["push", "full_resync"])
def test_sync_state_machine_team_log_lost_while_a_device_only_pins_it(loopback_server, monkeypatch, step):
    """R16-Z SM25a (gate 22 on 8914bac, team_log): B has not synced since the
    founding and holds no copy of the log. A changes the password and rotates
    its identity; the server loses the log; B takes the account keys over, and with them the confirmed
    genesis, so it refuses the empty log as its push or full resync. That is
    INV-8 (no pin forgotten on its own): B waits, and once A puts the log back
    (INV-7) B follows it. The model raised on the refusal."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        b = machine.devices["B"].vault
        assert not b.db.fetchall("SELECT seq FROM team_log LIMIT 1"), machine._trace()
        machine.change_password(_Scripted(device="A"), None)
        machine.rotate_identity(_Scripted(device="A"), None)
        machine.operator_loses_the_log()
        machine.create_folder(_Scripted(device="B", parent="ROOT"))
        if step == "push":
            machine.push(_Scripted(device="B"), None)
        else:
            machine.full_resync(_Scripted(device="B"))
        assert "B: waits for the lost team log, confirmed_genesis" in machine.log, machine._trace()
        machine._settle(lambda _obj: "server")
        assert machine._server_log(), machine._trace()
        assert b.db.fetchall("SELECT seq FROM team_log LIMIT 1"), machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_log_key_comes_back_after_the_folder(loopback_server, monkeypatch):
    """R16-Z SM26a (gate 23 on 6858912, team_log): A revokes a member, which
    re-keys a team folder; the server then loses the log records from the
    revocation on (a restore) and keeps the re-sealed folder. B pulls it:
    sealed with a key the log does not know, what is in the folder is not
    applied (fail-closed). A puts the lost records back (INV-7), but B judged
    it once at its pull and never again: B kept the items on the old key, and
    the new ones never showed, for good."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        folder = machine._folders("A")[0]
        machine._grant("A", member, folder, "read")
        machine._settle(lambda _obj: "server")
        kept = len(machine._server_log())
        machine.revoke(_Scripted(device="A", member=member), None)
        assert len(machine._server_log()) > kept, machine._trace()
        machine.create_folder(_Scripted(device="A", parent=folder))
        machine._push("A")
        machine.db._storage["team_log"] = sorted(
            machine.db._storage["team_log"], key=lambda r: r["seq"])[:kept]
        machine.log.append("server: lost the team log records from the revocation on")
        machine.pull(_Scripted(device="B"), None)
        ignored = machine.devices["B"].vault.db.get_meta_json("ignored_unauthorized_writes") or {}
        assert folder in ignored.values(), machine._trace()
        machine.pull(_Scripted(device="A"), None)  # puts the lost records back
        assert len(machine._server_log()) > kept, machine._trace()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.parametrize("all_of_it", [False, True], ids=["from the removal on", "all of it"])
def test_sync_state_machine_the_server_repairs_its_own_log(loopback_server, monkeypatch, all_of_it):
    """R13 log-repair (D5): as the two tests around it, but only the rows of
    ``team_log`` are deleted. The server puts them back from its own copy
    before the first device that asks reads them, one that never held them:
    nothing is ignored, held back or lost on any device."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        while len(machine._active_members()) < 2:
            machine._invite_member("A")
        keep, gone = machine._active_members()[:2]
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        folder = machine._folders("A")[0]
        machine._grant("A", keep, folder, "read")
        machine._grant("A", gone, folder, "read")
        machine._settle(lambda _obj: "server")
        kept = len(machine._server_log())
        machine.revoke(_Scripted(device="A", member=gone), None)
        machine.create_folder(_Scripted(device="A", parent=folder))
        machine._push("A")
        whole = machine._server_log()
        assert len(whole) > kept, machine._trace()
        delete_only_the_log(machine.db, 0 if all_of_it else kept)
        machine.log.append("server: lost the rows of team_log only")
        machine._member_sync(keep)
        assert machine._server_log()[:len(whole)] == whole, machine._trace()
        machine.pull(_Scripted(device="B"), None)
        assert not machine.devices["B"].vault.db.get_meta_json("ignored_unauthorized_writes"), machine._trace()
        assert machine._member_status(gone) == "revoked"
        machine._settle(lambda _obj: "server")
        current = teamlog.current_key(teamlog.replay(machine._server_log()), folder)
        for vault in (machine.members[keep].vault, machine.devices["B"].vault):
            assert vault.dek_mgr.unlock_dek(current), machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_member_envelope_comes_back_with_its_key(loopback_server, monkeypatch):
    """R19 (SecondAdminMachine@43 on e98b5a2): as SM26a, but for the member's
    envelope. A removes one of two members a folder is shared with, which
    re-keys it and seals the new key to the other; the server then loses the
    log records from the removal on and keeps the envelope. The member pulls
    it on a key its log does not name: it was ignored, and once A put the lost
    records back a delta pull never brought it again. The member lost the
    folder for good ('No authorized team envelope opens this key')."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        while len(machine._active_members()) < 2:
            machine._invite_member("A")
        keep, gone = machine._active_members()[:2]
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        folder = machine._folders("A")[0]
        machine._grant("A", keep, folder, "read")
        machine._grant("A", gone, folder, "read")
        machine._settle(lambda _obj: "server")
        kept = len(machine._server_log())
        machine.revoke(_Scripted(device="A", member=gone), None)
        assert len(machine._server_log()) > kept, machine._trace()
        machine.db._storage["team_log"] = sorted(
            machine.db._storage["team_log"], key=lambda r: r["seq"])[:kept]
        machine.log.append("server: lost the team log records from the removal on")
        machine._member_sync(keep)
        machine.pull(_Scripted(device="A"), None)  # puts the lost records back
        assert len(machine._server_log()) > kept, machine._trace()
        machine._settle(lambda _obj: "server")
        current = teamlog.current_key(teamlog.replay(machine._server_log()), folder)
        assert machine.members[keep].vault.db.fetchone(
            "SELECT 1 FROM access_envelopes WHERE dek_id = ? AND user_id = ?", (current, keep)
        ), f"{machine.members[keep].name} lost the folder's new key\n" + machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_the_admin_puts_back_a_handover_and_removal_the_server_lost(loopback_server, monkeypatch):
    """Capability run 1001 (R12-INV2): A hands the admin role to a member, who
    removes A; the server then loses the log from the handover on and keeps
    its rows (as SM26a/R19). The log it holds names the revoked A the admin.
    The new admin's next sync puts the lost records back (A's handover among
    them) and the team has its admin again: it revokes a member."""
    from sezam.vault.team_migration import hand_over_admin

    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    SecondAdminMachine.server = loopback_server
    machine = SecondAdminMachine()
    try:
        admin = machine.members[machine._second_admins()[0]]
        other = next(u for u in machine._active_members() if u != admin.user_id)
        first = machine._admin_user_id()
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
        kept = len(machine._server_log())
        dev = machine._command("A")
        hand_over_admin(dev.vault, dev.client, admin.user_id, lambda _fp: True)
        machine._member_sync(admin.user_id)
        revocation.revoke_member(admin.vault, machine._new_client(admin.vault), first)
        assert machine._member_status(first) == "revoked", machine._trace()
        machine.db._storage["team_log"] = sorted(
            machine.db._storage["team_log"], key=lambda r: r["seq"])[:kept]
        machine.log.append("server: lost the team log records from the handover on")
        assert teamlog.is_admin(teamlog.replay(machine._server_log()), first)
        machine._member_sync(admin.user_id)  # puts the lost records back
        state = teamlog.replay(machine._server_log())
        assert teamlog.is_admin(state, admin.user_id) and not state.members[first].active, machine._trace()
        revocation.revoke_member(admin.vault, machine._new_client(admin.vault), other)
        assert machine._member_status(other) == "revoked", machine._trace()
    finally:
        # A's devices belong to a removed account; the machine's settle and
        # attacks, made for A as the admin, end here.
        for dev in machine.devices.values():
            with contextlib.suppress(Exception):
                dev.vault.close()
        machine.devices.clear()
        machine.teardown()


def test_sync_state_machine_team_grant_not_sent_before_the_keys_are_taken_over(loopback_server, monkeypatch):
    """R16-Z SM26b (gate 23 on 6858912, team_log): B rotates the account's
    identity; A, not yet aware, shares a folder with a member. The grant is
    not sent (the key epoch is stale) and waits with its log records. A takes
    the new keys over; its push is lost and the server goes back to a backup
    from before the rotation, so A sends the rotation again and re-seals the
    envelopes it made: the new one went in the rotation's atomic batch, while
    the records stayed with the old one. The server refused it ('another
    account gets a key only with an access.set') and every push of A raised."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        machine.server_backup()
        machine.rotate_identity(_Scripted(device="B"), None)
        machine._push("B")
        folder = machine._folders("A")[0]
        machine._grant("A", member, folder, "write")
        assert _GRANT_DEFERRED in machine.log[-1], machine._trace()
        machine.push(_Scripted(device="A"), "after")
        machine.server_restore()
        machine._push("A")
        machine.track_member_keys()  # A sent its rotation again, onto a new key
        machine._settle(lambda _obj: "server")
        assert folder in machine.granted[member], machine._trace()
        state = teamlog.replay(machine._server_log())
        assert state.access.get(folder, {}).get(member) == "write", machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_rekey_waits_for_the_key_a_restore_lost(loopback_server, monkeypatch):
    """R16-Z SM26c (gate 23 on 6858912, team_log): B revoked a member and its
    re-key push failed (the batch stays pending). A finished the revocation
    and re-keyed the folder first; then the server went back to a backup and
    lost A's re-key, while the log got its folder.key back (INV-7). B's batch
    is refused (folder_key_moved), and no pull binds the folder to A's key
    until A sends it again: every push of B raised 'Atomic re-key batch
    conflict' and named 'sezam abandon-rekey'. It waits for A instead."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        folder = machine._folders("A")[0]
        machine._grant("A", member, folder, "read")
        machine._settle(lambda _obj: "server")
        machine.revoke(_Scripted(device="B", member=member), "before")
        assert rekey_batch(machine.devices["B"].vault.db), machine._trace()
        machine.server_backup()
        machine._push("A")
        machine._pull("A")
        machine.server_restore()
        machine._pull("A")  # puts the lost records back
        machine._push("B")
        assert "B: push raised" not in machine._trace(), machine._trace()
        machine._settle(lambda _obj: "server")
        assert not rekey_batch(machine.devices["B"].vault.db), machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_log_stolen_key_the_member_copy_names(loopback_server, monkeypatch):
    """Deep run on 0daf5f2 (R16-Z SM13, test harness): the member's copy of
    the log predates B's identity rotation. The 'stolen admin key' forgery on
    the lost log was signed with the admin's current key, which that copy does
    not hold, and building it failed (bad_signature) before anything reached
    the server. The thief signs with the key the member's copy trusts."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine._member_sync(member)
        machine.rotate_identity(_Scripted(device="B"), None)
        machine.pull(_Scripted(device="A"), None)  # A takes the new key too
        machine.operator_loses_the_log(
            _Scripted(forger=member), race="stolen admin key, second admin on the way", path="restore")
        assert any("forges stolen admin key, second admin on the way onto the lost log -> restore refused"
                   in line for line in machine.log), machine._trace()
        # m6 waits (its copy cannot put the log back); B, holding the rotation, does.
        machine._settle(lambda _obj: "server")
        assert machine._server_log() and not machine.waiting, machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_log_lost_grant_to_a_removed_member(loopback_server, monkeypatch):
    """Deep run on 07487c3 (R16-Z SM15, test harness): the server lost B's
    grant to m6 (restored from a backup), A removed m6, and B sent its lost
    grant again: the log refuses it (not_active) and B sets it aside. The
    user's way out was 'sezam team-log discard N'. R17-N8 (capability finding
    689): the removal B pulls takes the grant still waiting there; nothing
    is left to set aside or discard."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine.create_folder(_Scripted(device="B", parent="ROOT"))
        machine.push(_Scripted(device="B"), None)
        machine.pull(_Scripted(device="A"), None)
        machine.pull(_Scripted(device="B"), None)
        machine.server_backup()
        machine._grant("B", member, machine._folders("B")[-1], "read")
        machine.server_restore()
        machine.pull(_Scripted(device="A"), None)
        machine.revoke(_Scripted(device="A", member=member), None)
        machine._settle(lambda _obj: "server")
        logged = teamlog.replay(machine._server_log())
        assert not logged.members[member].active, machine._trace()
        assert all(member not in access for access in logged.access.values()), machine._trace()
        b = machine.devices["B"].client
        assert not b.set_aside_team_changes() and not b.pending_team_changes(), machine._trace()
        assert not b.pending_team_grants(), machine._trace()
    finally:
        machine.teardown()


@pytest.mark.parametrize("reseeder", ["A", "B"])
def test_sync_state_machine_team_log_server_lost_and_reseeded(loopback_server, monkeypatch, reseeder):
    """Review 10 section 6: the reseed in the machine. A folder shared with
    the member, B's edit it sent and one it has not, the member's own write;
    the server's database is lost, a device reseeds it (one that pulled B's
    sent edit, or B itself), the member rejoins, the other devices take the
    full resync. Nothing any of them held is lost and every device ends on
    the one log."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        folder = machine._folders("A")[0]
        machine._grant("A", member, folder, "write")
        machine._member_sync(member)
        machine.member_write(_Scripted(member=member), "add folder")
        machine._member_sync(member)
        for _ in range(2):
            entry = machine._entries("B")[0]
            machine.edit_entry(_Scripted(device="B", entry=entry))
            if _ == 0:
                machine.push(_Scripted(device="B"), None)
        machine.pull(_Scripted(device="A"), None)
        machine.track_member_keys()  # an invariant: Hypothesis runs it, a script does not
        machine.operator_loses_the_server_and_a_device_reseeds(_Scripted(reseeder=reseeder))
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
        assert machine._server_log(), machine._trace()
        assert member in machine._active_members(), machine._trace()
    finally:
        machine.teardown()


@pytest.mark.parametrize("remover", ["A", "B"])
def test_sync_state_machine_team_log_raised_to_write_then_removed(loopback_server, monkeypatch, remover):
    """R17-N8 (review c02cc47, state machine seed 20261127): B raised m6 to
    write; the new envelope and its access.set waited in B's atomic batch
    (the push failed). Then m6 was removed (on B, or on A and B pulled it).
    The batch still carried the access.set and the envelope: the log refused
    the record (not_active) on every push, reported as "another device
    re-keyed the folder first", and m6's folders were never re-keyed."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine.member_sync(_Scripted(member=member))  # confirms the founder
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()  # an invariant: Hypothesis runs it, a script does not
        top = machine._folders("B")[0]
        machine._grant("B", member, top, "read")
        machine._settle(lambda _obj: "server")
        machine.track_member_keys()
        undo = _fail_once(machine.devices["B"].client, "POST", "/api/sync", "before")
        try:
            machine._grant("B", member, top, "write")
        finally:
            undo()
        batch = pending_store.rekey_batch(machine.devices["B"].vault.db)
        assert batch.get("team_changes"), machine._trace()
        if remover == "A":
            machine.pull(_Scripted(device="A"), None)
        machine.revoke(_Scripted(device=remover, member=member), None)
        machine._settle(lambda _obj: "server")
        assert not pending_store.rekey_batch(machine.devices["B"].vault.db), machine._trace()
        logged = teamlog.replay(machine._server_log())
        assert not logged.members[member].active, machine._trace()
        assert all(member not in access for access in logged.access.values()), machine._trace()
    finally:
        machine.teardown()


def test_sync_state_machine_team_handover_after_a_concurrent_move(loopback_server, monkeypatch):
    """R16-N2 (nightly stateful-deep 45604036980 on d441587, TeamLogMachine)."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        top = machine._folders("A")[0]
        snap = snapshot(machine.devices["A"].vault)
        below = next(f for f in machine._folders("A") if snap[f][2] == top)
        entry = next(e for e in machine._entries("A") if snap[e][2] == top)
        machine.member_sync(_Scripted(member=member))  # confirms the founder
        machine._settle(lambda _obj: "server")
        machine._grant("A", member, top, "read")
        machine.concurrent_change(_Scripted(devices=["A", "B"], object=entry, target=below,
                                            **{"A op": "move", "B op": "move"}), push_first=False)
        machine.yield_the_admin_role_and_take_it_back(
            _Scripted(member=member, device="A", folder=below), chain=True, unsent=True)
        machine.track_member_keys()  # an invariant: Hypothesis runs it, a script does not
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_team_grant_above_a_team_folder_on_a_stale_log(loopback_server, monkeypatch):
    """R16-N2 (nightly stateful-deep 45604036980 on d441587, TeamLogMachine,
    second failure after the first was fixed): B, whose copy of the log is
    older than A's grant of F2, makes a folder in F2 and shares F1 above it.
    The grant went by that copy: F2 looked unlogged and the folder B made
    there went into the log as a team folder of its own. Its key then reached
    m6 by a handover and the admin who took the role back did not hold the
    folder to re-key it (an_envelope_goes_with_its_access)."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine.member_sync(_Scripted(member=member))  # confirms the founder
        machine._settle(lambda _obj: "server")
        snap = snapshot(machine.devices["A"].vault)
        top = next(f for f in machine._folders("A") if snap[f][2] not in machine._folders("A"))
        below = next(f for f in machine._folders("A") if snap[f][2] == top)
        machine._grant("A", member, below, "read")  # B does not pull it
        before = set(machine._folders("B"))
        name = machine._token("F")
        machine._local("B", f"create folder {name} under {below}", lambda v: v.create_node(name, below))
        made = (set(machine._folders("B")) - before).pop()
        machine._grant("B", member, top, "write")
        logged = teamlog.replay(machine._server_log())
        assert top in logged.folders and below in logged.folders, machine._trace()
        assert made not in logged.folders, (
            f"the grant of {top} logged {made}, a folder below the team folder {below}\n" + machine._trace())
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_team_write_on_a_copy_moved_here_unsent(loopback_server, monkeypatch):
    """R16-N2 (nightly stateful-deep 45604036980 on d441587, TeamLogMachine,
    third failure): B moves an entry of F1 into F3 and has not pushed it. m6,
    who may write in F1 but only read F3, re-keys F1 as admin for a while: its
    copy of the entry stays in F1. B judged that copy as leaving F3 (its own
    unsent move) and refused it, so B's move conflicted on every push and the
    sync never settled. Web and phone judge it from the server copy."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        member = machine._active_members()[0]
        machine.member_sync(_Scripted(member=member))  # confirms the founder
        snap = snapshot(machine.devices["A"].vault)
        top = next(f for f in machine._folders("A") if snap[f][2] not in machine._folders("A"))
        entry = next(e for e in machine._entries("A") if snap[e][2] == top)
        name = machine._token("F")
        machine._local("A", f"create folder {name}", lambda v: v.create_node(name))
        other = next(f for f in machine._folders("A") if f not in snap)
        machine._settle(lambda _obj: "server")
        machine._grant("A", member, top, "write")
        machine._grant("A", member, other, "read")
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
        machine._local("B", f"move entry {entry} to {other}", lambda v: v.move_entry(entry, other))
        machine.yield_the_admin_role_and_take_it_back(
            _Scripted(member=member, device="A", folder=top), chain=False, unsent=False)
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_team_log(loopback_server):
    TeamLogMachine.server = loopback_server
    run_state_machine_as_test(
        TeamLogMachine,
        settings=settings(
            max_examples=DEEP or 8,
            stateful_step_count=25,
            deadline=None,
            derandomize=not DEEP,
            database=None,
            suppress_health_check=list(HealthCheck),
            print_blob=True,
        ),
    )


@pytest.mark.parametrize("program", property_seeds.load_programs("test_sync_state_machine.py"),
                         ids=lambda p: p["name"])
def test_sync_state_machine_saved_program(loopback_server, monkeypatch, program):
    """#501: the saved counterexamples kept as step programs pass. A program
    with "phone" (R19: a stateful-phone counterexample) runs the phone app's
    rules, so it needs flutter as the stateful-phone job does."""
    if program.get("phone"):
        _phone_or_skip()
    monkeypatch.setattr(sys.modules[__name__], "PHONE", bool(program.get("phone")))
    machine = {m.__name__: m for m in (SecondAdminMachine, TeamLogMachine)}[program["target"]]
    machine.server = loopback_server
    property_seeds.replay_program(machine, program)


def test_sync_state_machine_org_recovery_on_a_device_behind_a_rotation(loopback_server, monkeypatch):
    """#513 (manual stateful-phone 46488037634 on 2670dc1, TeamLogMachine):
    A rotates the account identity, then B, not yet synced, sets up org
    recovery. Asking the server whether that recovery is usable crashed the
    run with KeyEpochStale instead of waiting for B to take the keys over;
    after settle the server holds the recovery or B says it does not."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.rotate_identity(_Scripted(device="A"), None)
        machine.setup_org_recovery(_Scripted(device="B"))
        assert machine.org is not None and machine.org[0] == "B", machine._trace()
        assert not machine._org_recovery_usable(), machine._trace()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_add_member_on_a_device_behind_a_key_change(loopback_server, monkeypatch):
    """#513 (manual stateful-deep 46488037634 on 2670dc1, TeamLogMachine,
    'epoch_stale'): B's password change did not reach the server, A's did;
    then B invites a member. 'sezam team-log add-member' crashed the run with
    KeyEpochStale; as 'sezam push' does, the password takes the keys over and
    the member is added."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.change_password(_Scripted(device="B"), "before")
        machine.change_password(_Scripted(device="A"), None)
        machine._push("A")
        machine._invite_member("B")
        user_id = next(reversed(machine.members))
        state = machine.devices["B"].client.team_state()
        assert state is not None and user_id in state.members, machine._trace()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_new_admin_does_not_fold_a_folder_key_it_cannot_open(loopback_server, monkeypatch):
    """#513 (manual stateful-deep 46519984300 on 1e1ed63, TeamLogMachine):
    A makes a subfolder (a key of its own) in its folder, B, not yet synced,
    grants the folder to m6, so the log does not name that key. A hands the
    admin role to m6: m6 pulled the subfolder and, now the admin, folded its
    key into the parent's. Only A's KEK opens it; m6's sync crashed with
    CryptoError. A folds it once the role is back."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine._invite_member("A")
        member = next(reversed(machine.members))
        snap = snapshot(machine.devices["A"].vault)
        top = next(f for f in machine._folders("A") if snap[f][2] not in machine._folders("A"))
        name = machine._token("F")
        machine._local("A", f"create folder {name} under {top}", lambda v: v.create_node(name, parent_id=top))
        machine._grant("B", member, top, "read")
        machine.track_member_keys()
        machine.yield_the_admin_role_and_take_it_back(
            _Scripted(member=member, device="A"), chain=False, unsent=False)
        machine.track_member_keys()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_reseed_by_a_device_behind_a_rotation(loopback_server, monkeypatch):
    """#513 (manual stateful-deep 46519984300 on 1e1ed63, SecondAdminMachine,
    three counterexamples): B rotates the identity and pushes, the server is
    lost, and A, which never pulled the rotation, reseeds it on the old key.
    B's full resync puts the log back (it retires that key) and queues its
    rotation again. Until B pushes it, the account signs in on a retired key:
    C's full resync, A's push and m6's rejoin wait for B (fail-closed). A's
    push was refused as 'Scoped JWT (key_retired)', with neither cause nor
    way out; the server now says identity_key_retired there too. After B's
    push every device takes the new key over and m6's rejoin resumes."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.connect_another_device()
        machine.rotate_identity(_Scripted(device="B"), None)
        machine._push("B")
        machine.operator_loses_the_server_and_a_device_reseeds(_Scripted(reseeder="A"))
        machine._settle(lambda _obj: "server")
        keys = {bytes(dev.vault.keypair.signing_pk) for dev in machine.devices.values()}
        assert len(keys) == 1, machine._trace()
    finally:
        machine.teardown()


def test_a_member_pull_holds_back_only_what_a_retired_key_signed(loopback_server, monkeypatch):
    """#513 capability run 792: in the test above, until B sends its rotation
    again, A's objects on the reseeded server carry a key the log retired.
    Each member's pull refused its whole batch over them, and m6's rejoin
    stayed pending ('server_reseed') on its closing pull. Only those objects
    wait now (held_for_retired_key, judged again on every pull); the rejoin
    finishes, and after B's push they come in."""
    from sezam.vault import pending_states

    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.connect_another_device()
        machine.rotate_identity(_Scripted(device="B"), None)
        machine._push("B")
        machine.operator_loses_the_server_and_a_device_reseeds(_Scripted(reseeder="A"))
        assert machine._rotation_the_log_waits_for() == "B", machine._trace()
        members = [u for u, m in machine.members.items() if m.vault is not None]
        assert members, machine._trace()
        held_somewhere = False
        for user_id in members:
            vault = machine.members[user_id].vault
            assert pending_states.reseed_state(vault.db) is None, machine._trace()
            machine._new_client(vault).pull()  # judged again: still held, nothing raised
            if vault.db.get_meta_json(pending_states.RETIRED_KEY_HELD_META):
                held_somewhere = True
                assert "held_for_retired_key" in {s.key for s in pending_states.pending_states(vault)}
        assert held_somewhere, machine._trace()
        machine._settle(lambda _obj: "server")
        for user_id in members:
            vault = machine.members[user_id].vault
            assert not vault.db.get_meta_json(pending_states.RETIRED_KEY_HELD_META), machine._trace()
    finally:
        machine.teardown()


def test_cli_team_log_add_member_on_a_device_behind_a_key_change(loopback_server, monkeypatch):
    """#513 push CI 46519856675 (commit discipline): the test above runs the
    machine's own retry, not the command. Here 'sezam team-log add-member'
    itself runs on B behind A's key change: it asks for the account password,
    takes the keys over and adds the member, with no retry around it."""
    from click.testing import CliRunner

    from sezam import cli
    from sezam.vault import team_migration

    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.change_password(_Scripted(device="B"), "before")
        machine.change_password(_Scripted(device="A"), None)
        machine._push("A")
        dev = machine.devices["B"]
        local_password, account_password = dev.password, machine._account_password()
        real_add = team_migration.add_member
        runs = []

        def add_through_the_cli(vault, client, user_id, confirm):
            if vault is not dev.vault or runs:
                # The command's own add_member calls (runs holds a marker).
                return real_add(vault, client, user_id, confirm)
            fingerprint = machine.members[user_id].vault.keypair.fingerprint
            runs.append(None)
            dev.vault.lock()  # a new process: it unlocks and connects by itself
            runs[0] = CliRunner().invoke(
                cli.main, ["team-log", "add-member", user_id, "--fingerprint", fingerprint])
            assert runs[0].exit_code == 0, (runs[0].output, runs[0].exception, machine._trace())
            dev.vault.unlock(account_password)
            dev.password = account_password
            dev.client = machine._new_client(dev.vault)

        prompts = {"Current account password: ": account_password}
        monkeypatch.setattr(team_migration, "add_member", add_through_the_cli)
        monkeypatch.setattr(cli, "_open_vault", lambda: dev.vault)
        monkeypatch.setattr(cli, "_get_password", lambda prompt="": prompts.get(prompt, local_password))
        for name in ("_check_rate_limit", "_record_failed_attempt", "_clear_failed_attempts", "_clear_session"):
            monkeypatch.setattr(cli, name, lambda: None)
        machine._invite_member("B")
        assert len(runs) == 1, machine._trace()
        result = runs[0]
        assert result.exit_code == 0, (result.output, result.exception, machine._trace())
        assert "Adopted the new account password" in result.output, result.output
        assert "is a member of the team log" in result.output, result.output
        user_id = next(reversed(machine.members))
        state = dev.client.team_state()
        assert state is not None and user_id in state.members, machine._trace()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


def test_sync_state_machine_ai_off_anchors_while_a_rotation_waits(loopback_server, monkeypatch):
    """#513 (manual stateful-deep 46488037634 on 2670dc1, TeamLogMachine): A
    rotated its identity and the push did not reach the server, so the
    server still knows the old key. 'sezam ai off' then logged in with the
    new key only and the 'off' stayed unanchored on a plain 401."""
    monkeypatch.setattr(sys.modules[__name__], "coverage_event", lambda _name: None)
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        machine.rotate_identity(_Scripted(device="A"), "before")
        assert ai_access.anchor_expected(machine.devices["A"].vault), machine._trace()
        machine.ai_off(_Scripted(device="A"), held=False, down=False)
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()


@pytest.mark.parametrize("seed", property_seeds.load("test_sync_state_machine.py"), ids=str)
def test_sync_state_machine_saved_counterexample(loopback_server, seed):
    """Review e443cbc P2: every counterexample in property_seeds.txt passes."""
    machine = {m.__name__: m for m in (SecondAdminMachine, TeamLogMachine)}[seed.target]
    machine.server = loopback_server
    property_seeds.replay_machine(
        machine,
        seed,
        settings(stateful_step_count=25, deadline=None, database=None, suppress_health_check=list(HealthCheck)),
    )


class _PhoneSignsInWithTheWeb(SecondAdminMachine):
    """Where the web signs in after a full resync, the account's phone signs
    in too (the same rules, so a SecondAdminMachine seed replays unchanged)."""

    def _web_login(self) -> None:
        super()._web_login()
        if self.phone is None and "C: full resync" in self.log:
            self.open_phone()
            web, phone = self._web_snap(self.web_view), self._phone_snap(self.phone_view)
            assert set(web) <= set(phone), (
                f"P: does not show {sorted(set(web) - set(phone))}, which the web shows\n" + self._trace())


def test_sync_state_machine_phone_reads_through_own_archive(loopback_server):
    """R19 #523 (capability run 823): seed @61's trajectory. A's re-key took
    back the envelope another admin's re-key had given the account and left
    the old key in an archive under its new key; the server lost the re-key's
    log record; C took the account keys over and resynced. The log names the
    old key current and no envelope opens it: the phone, like the desktop and
    the web, opens it through the account's own archive and shows the
    folder's objects (failed before: an item missing at the phone's sign-in).
    And what a pull refused as sealed with a key the log did not know yet is
    judged again once the log names it (failed before: F2 and E4 never came
    back in a delta pull, the settle did not converge)."""
    _phone_or_skip()
    seed = next(s for s in property_seeds.load("test_sync_state_machine.py")
                if s.why.startswith("R19 #523 second_admin default on 58799fe: the web pull held F2"))
    _PhoneSignsInWithTheWeb.server = loopback_server
    property_seeds.replay_machine(
        _PhoneSignsInWithTheWeb,
        seed,
        settings(stateful_step_count=25, deadline=None, database=None, suppress_health_check=list(HealthCheck)),
    )


def test_sync_state_machine_phone_keeps_the_web_change(loopback_server, monkeypatch):
    """R11-P0-6 (nightly stateful-phone 47257938954 on de4a889, TeamLogMachine):
    the web user's change was lost without a conflict (red on de4a889; R11-P0-1
    and P0-4 keep what the server lacks or has older before the server's state
    is taken). The phone's rules are on, so the blob lives here, not in
    property_seeds.txt, whose replay runs with the phone off."""
    _phone_or_skip()
    monkeypatch.setattr(sys.modules[__name__], "PHONE", True)
    TeamLogMachine.server = loopback_server
    seed = property_seeds.Seed(
        "test_sync_state_machine.py", "TeamLogMachine", "6.170.15",
        "AXicbZHrSgNRDIQz3XpXtEUQsSD2j3hBtNSKIq0fKPgGvv+bmEvXZbHsOSEnk0wmWeMHxBZ7zMyUX5wyeVVeBteAPP0UM/a54Frc9kq7"
        "yl5h4Yy4w7ylov5e7AaBI345sAg+Gvny+HEinnUo3pm3dPqnr+uyluGlNyTdi3X9VjyxDMfPQFwlkH3dTngQ3232wNjmmcYzx1bvhRiK"
        "qYU/C4xRDrlh8rC+lmRqapy5lZ438SHnPtpYyzRyPlOIKDHebulNGXYkufavCK4C3uHMasIJl5yI81qE2j/WX9Xfxnh1uibk6RdwBSko",
        "web change lost without a conflict", 0)
    property_seeds.replay_machine(
        TeamLogMachine,
        seed,
        settings(stateful_step_count=25, deadline=None, database=None, suppress_health_check=list(HealthCheck)),
    )


def test_sync_state_machine_phone_org_recovery_push_after_the_log_is_lost(loopback_server, monkeypatch):
    """R11 close-out (manual CI 47546441710 stateful-phone on c923541,
    TeamLogMachine): B ran org recovery, its push landed with the reply lost,
    then the server lost the team log. B holds a copy of the log, yet its
    next push stopped on AdminWaitsForTeamLog (team_log_required for its
    personal DEK metadata) instead of putting the log back first (INV-7).
    CI blob + a final stop step (the failing step now passes)."""
    _phone_or_skip()
    monkeypatch.setattr(sys.modules[__name__], "PHONE", True)
    TeamLogMachine.server = loopback_server
    seed = property_seeds.Seed(
        "test_sync_state_machine.py", "TeamLogMachine", "6.170.15",
        "AXicjZBdCsJADIST1gpKi4IVVEQoCD74A+KLUIt8WMUTeP+jmGxLQUFwszDJkBlmV3hx5EJJpH5EhAzB4K6kBnkYMmlIUa7MlaRdVlG/KhR8LJasmYbuSdFyS/ZttxFM8jC30EyUISch9qE2yioSZspBiJzscxYSl9bOJM7lbH21Mzc3S1bpdzRpBqswBnDGDRfEnnXV5c7pKSN23y7622XMzWKE7JW9Y2A/96fakJSDa/UN/y4hCQ==",
        "org recovery push after the server lost the team log", 0)
    property_seeds.replay_machine(
        TeamLogMachine,
        seed,
        settings(stateful_step_count=25, deadline=None, database=None, suppress_health_check=list(HealthCheck)),
    )
