"""Review 11 (de4a8891) part 5, R11-P2-2: the ratchet of implementations is
differential. Every client function of the CORE_UNIFICATION table below is
run on the shared vectors (tests/vectors/) and must give the answer the core
gives on the same input - and must ask the core for it.

The name search of tests/test_core_ratchet.py missed 11 of 14 copies of a rule
inserted under another name, and counted any call( as a call into the core.
A copy here fails whatever its name: on the vectors where it answers
otherwise, and on all of them by not asking the core.

The table is a ratchet too: every operation of the core either has a row or
is in NOT_YET; a new operation comes with its row, and NOT_YET only shrinks.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Callable

import pytest
import sezam_sync_core

from server.app import auth as server_auth
from server.app import personal_tree, team_log
from server.app.models import schemas
from server.app.routers import ai_policy as server_ai
from server.app.routers import recovery as server_recovery
from server.app.routers import sync as server_sync
from sezam import teamlog, usernames
from sezam.crypto import kdf, padding
from sezam.mcp import remote_policy
from sezam.vault import (
    key_rotation, key_store, reseed, sync_common, sync_core, sync_orphans, sync_pull, sync_push, sync_vouchers, team_log_state,
)
from tests.node_support import requires_node
from tests.test_core_ratchet import core_operations
from tests.test_not_served_vectors import desktop_rows as _desktop_rows
from tests.test_r11_p2_1d_folder_key_in_core import _input as _folder_input
from tests.test_r11_p2_1d_folder_key_in_core import _page as _folder_page
from tests.test_review_web import _function, _run_source

ROOT = Path(__file__).resolve().parents[1]
REFUSED = "<refused>"


def _vectors(name: str) -> dict:
    return json.loads((ROOT / "tests" / "vectors" / name).read_text(encoding="utf-8"))


def _without(case: dict, *keys: str) -> dict:
    return {k: v for k, v in case.items() if k not in ("name", "expect", "message", "why", *keys)}


# ── The vectors, as the core's input ──────────────────────────────────────

SIGNED = _vectors("signed_messages.json")
FORMATS = _vectors("formats.json")
PADDING = _vectors("padding.json")
TRUST = _vectors("team_log_trust.json")
SERVER = _vectors("server_rules.json")
FOLDER_KEY = _vectors("folder_key.json")
PASSWORDS = _vectors("password_forms.json")
NOT_SERVED = _vectors("not_served.json")
KEY_STORE = _vectors("key_store.json")
LOST = _vectors("lost_by_server.json")
GATE = _vectors("rollback_gate.json")
CURSOR = _vectors("next_cursor.json")
NUMBERS = _vectors("numbers.json")
# Every head a server serves in tests/vectors/team_log_mismatch.json, as the
# pull (team_log_head) and the team log endpoint (head) reply with it.
HEAD_REPLIES = list({
    (field, text): {"text": text, "field": field}
    for case in _vectors("team_log_mismatch.json")["cases"] if case["name"].startswith("fresh/")
    for field in ("team_log_head", "head")
    for text in [json.dumps({field: case["server"]["head"]})]
}.values())


def _key_rotation_cases() -> list[dict]:
    good = _without(SIGNED["key_rotation"][0])
    refused = []
    for case in SIGNED["key_rotation_refused"]:
        bad = dict(good, **{k: v for k, v in _without(case).items() if k != "short_key"})
        if case.get("short_key"):
            bad["old_signing_pk"] = bad["old_signing_pk"][:62]
        refused.append(bad)
    return [_without(c) for c in SIGNED["key_rotation"]] + refused


def _overridden(good: dict, refused: list[dict]) -> list[dict]:
    return [dict(_without(good), **_without(case)) for case in refused]


def _uploader_input(case: dict) -> dict:
    teams = SERVER["teams"]
    return {**_without(case), **{side: teams[case[side]] if case[side] is not None else None
                                 for side in ("before", "current")}}


# ── The clients, answering in the core's form ─────────────────────────────

class _TrustDb:
    def __init__(self, case: dict):
        self.case = case

    def fetchall(self, sql, *args):
        return [{"body": b} for b in self.case["bodies"]]

    def get_meta(self, name):
        return self.case.get("confirmed_genesis")

    def get_meta_json(self, name):
        return self.case.get("confirmed_member_keys")


def _lineage(a: dict) -> dict:
    founder, keys = team_log_state.founder_key_lineage(_TrustDb(a))
    return {"founder_id": founder, "keys": sorted(map(list, keys))}


def _trusted(a: dict) -> bool:
    keypair = SimpleNamespace(signing_pk=bytes.fromhex(a["signing_pk"]),
                              encryption_pk=bytes.fromhex(a["encryption_pk"]))
    return team_log_state.log_trusted(_TrustDb(a), a["user_id"], keypair,
                                      SimpleNamespace(genesis_hash=a["genesis_hash"]))


def _posters(a: dict) -> list:
    got = sync_vouchers.voucher_posters(
        a["signer_id"], a["signer_key"], a["user_id"], a["signing_pk"],
        {"team": a["team"]} if a["team"] is not None else {}, a["trusted"])
    return [list(p) for p in got]


def _member_state(member_id: str, keys, role: str, active: bool) -> teamlog.TeamState:
    return teamlog.TeamState(members={member_id: teamlog.Member(member_id, keys[0], keys[1], role, active)})


def _restored_keys(a: dict):
    b, acc, m = a["before"], a["account"], a["member_id"]
    before = _member_state(m, (b["signing_pk"], b["encryption_pk"]), "admin" if b["admin"] else "member",
                           True) if b else teamlog.TeamState()
    current = _member_state(m, a["current_keys"], "member", a["current_active"])
    row = None if acc is None else (
        "active" if acc["active"] else "disabled", False,
        None if acc["signing_pk"] is None else bytes.fromhex(acc["signing_pk"]),
        None if acc["encryption_pk"] is None else bytes.fromhex(acc["encryption_pk"]),
    )
    return team_log.restored_keys_refusal(
        m, before, a["bodies"], [{"admin": s} for s in a["step_admin"]], row, current,
        locked=a["locked"], uploader_team_admin=a["uploader_team_admin"])


def _uploader_admin(a: dict) -> bool:
    u = a["uploader"]
    row = None if u is None else ("active" if u["active"] else "disabled", u["cached_admin"])
    before = teamlog.TeamState.from_core(a["before"]) if a["before"] is not None else None
    return team_log._uploader_team_admin(row, before, teamlog.TeamState.from_core(a["current"]), a["user_id"])


def _revoked_author(a: dict):
    u = a["uploader"]
    row = None if u is None else ("active" if u["active"] else "disabled", u["cached_admin"])
    before = teamlog.TeamState.from_core(a["before"]) if a["before"] is not None else None
    rows = {uid: None if r is None else (r["status"], r["cached_admin"]) for uid, r in a["rows"].items()}
    return team_log.revoked_author_refusal(row, before, teamlog.TeamState.from_core(a["current"]), rows,
                                           a["user_id"], a["revoked_authors"])


def _revoked_author_input(case: dict) -> dict:
    return {**_without(case), "before": SERVER["teams"][case["before"]] if case["before"] is not None else None,
            "current": SERVER["teams"][case["current"]]}


def _tree_owner(a: dict):
    import asyncio

    async def node_row(cur, node_id, cache):
        row = a["nodes"].get(node_id)
        return tuple(row) if row else None

    async def ever_admin(cur, owner_id, cache):
        return a["ever_admin"].get(owner_id, True)

    real = personal_tree.node_row, personal_tree.ever_admin
    personal_tree.node_row, personal_tree.ever_admin = node_row, ever_admin
    try:
        return asyncio.run(personal_tree.tree_owner(None, a["node_id"], {}))
    finally:
        personal_tree.node_row, personal_tree.ever_admin = real


def _is_below(a: dict) -> bool:
    import asyncio

    from server.app.routers import sync

    async def node_row(cur, node_id, cache):
        row = a["nodes"].get(node_id)
        return tuple(row) if row else None

    real, personal_tree.node_row = personal_tree.node_row, node_row
    try:
        return asyncio.run(sync._is_below(None, a["node_id"], a["ancestor_id"], {}))
    finally:
        personal_tree.node_row = real


def _unvouched(a: dict) -> list[int]:
    """The objects the server refuses a rotation over, one refusal at a time
    (it stops at the first): each signed by the retired key (the vectors'
    keys are tests/team_log_trust_vectors _sk(1..3))."""
    import asyncio

    from nacl.signing import SigningKey

    from server.app.errors import ApiError
    from server.app.routers import sync
    from sezam import key_vouchers

    sk = next(k for k in (SigningKey(bytes([n]) * 32) for n in range(1, 10))
              if bytes(k.verify_key).hex() == a["old_signing_pk"])
    rows = {}
    for index, obj in enumerate(a["objects"]):
        fields = {k: v for k, v in obj.items() if k != "signed"}
        try:
            signature = sk.sign(key_vouchers.signed_message(**fields)).signature if obj["signed"] else None
        except ValueError:
            signature = b"\x00" * 64  # no message: a signature that cannot hold
        rows[index] = (fields["id"], fields["object_type"], fields["parent_ref"], fields["target_user_id"],
                       fields["is_deleted"], fields["version"], fields["payload_hash"], signature)

    class Cur:
        async def execute(self, *_):
            pass

        async def fetchall(self):
            return list(rows.values())

    vouched = {tuple(e) for e in a["vouched"]}
    refused = []
    while True:
        try:
            asyncio.run(sync._require_vouched(Cur(), a["user_id"], bytes.fromhex(a["old_signing_pk"]), vouched))
            return refused
        except ApiError as e:
            index = next(i for i, row in rows.items() if f"leave out {row[0]} " in str(e.detail))
            refused.append(index)
            del rows[index]


def _is_hex(text: str) -> bool:
    try:
        bytes.fromhex(text)
    except ValueError:
        return False
    return True


_KEYS = ("old_signing_pk", "old_encryption_pk", "new_signing_pk", "new_encryption_pk")


def _rotation(build):
    return lambda a: build(a["user_id"], *(bytes.fromhex(a[k]) for k in _KEYS)).hex()


def _reseed(build):
    return lambda a: build(bytes.fromhex(a["challenge"]), a["user_id"], a["username"], bytes.fromhex(a["signing_pk"]),
                           bytes.fromhex(a["encryption_pk"]), a["key_epoch"], rejoin=a["rejoin"]).hex()


def _rewrap(build):
    return lambda a: build(a["user_id"], a["key_epoch"], a["threshold"], a["total_shares"],
                           bytes.fromhex(a["wrapped_kek"])).hex()


# The page: an expression over the case `c` (the core's input), and the
# functions of app.js it needs.
@dataclass
class Page:
    expression: str
    functions: tuple[str, ...]
    stubs: str = ""


def _desktop_gate(a: dict) -> str:
    return sync_pull.pull_gate(
        a["checkpoint"]["seq"], a["checkpoint"].get("anchor_token"), a["reply"],
        rollback_pending=a["rollback_pending"], recheck=a["recheck"], gone=a["reply"]["gone"])


@dataclass
class Row:
    op: str
    cases: list[dict]
    desktop: Callable[[dict], object] | None = None
    server: Callable[[dict], object] | None = None
    # The page: a Page, or a runner of its own (cases -> [{answer, asked}]).
    web: Page | Callable[[list[dict]], list[dict]] | None = None
    # The phone's function for the op in mobile/test/core_differential_test.dart.
    phone: bool = False
    # Cases a client cannot be given (the desktop always holds its keys...).
    skip: dict[str, Callable[[dict], bool]] = field(default_factory=dict)
    # The client's answer and the core's in one form (an unordered set...).
    normal: Callable[[object], object] = lambda x: x
    # The core's input from a case (a case may carry what only a client is given).
    core_input: Callable[[dict], dict] = lambda a: a


CORE_UNIFICATION = [
    Row("auth_challenge_message",
        [_without(c) for c in SIGNED["auth_challenge"]]
        + [{"current_key": False, **_without(c)} for c in SIGNED["auth_challenge_refused"]],
        desktop=lambda a: sync_common.auth_challenge_message(a["challenge"], a["current_key"]).hex(),
        server=lambda a: server_auth.auth_challenge_message(bytes.fromhex(a["challenge"]), a["current_key"]).hex(),
        # The server is given bytes: a challenge that is no hex never reaches it.
        skip={"server": lambda a: not _is_hex(a["challenge"])}),
    Row("key_rotation_message", _key_rotation_cases(),
        desktop=_rotation(sync_common.key_rotation_message),
        server=_rotation(server_auth.key_rotation_message),
        web=Page("bytesToHex(keyRotationMessage(c.user_id, hexToBytes(c.old_signing_pk),"
                 " hexToBytes(c.old_encryption_pk), hexToBytes(c.new_signing_pk), hexToBytes(c.new_encryption_pk)))",
                 ("keyRotationMessage",)),
        phone=True),
    Row("reseed_message", [_without(c) for c in SIGNED["reseed"]],
        desktop=_reseed(reseed.reseed_message), server=_reseed(server_auth.reseed_message),
        # The phone builds the rejoin message only (rejoinMessage).
        phone=True, skip={"phone": lambda a: not a["rejoin"]}),
    Row("org_recovery_rewrap_message",
        [_without(c) for c in SIGNED["org_recovery_rewrap"]]
        + _overridden(SIGNED["org_recovery_rewrap"][1], SIGNED["org_recovery_rewrap_refused"]),
        desktop=_rewrap(key_rotation.org_recovery_rewrap_message),
        server=_rewrap(server_recovery.org_recovery_rewrap_message)),
    Row("ai_policy_message",
        [_without(c) for c in SIGNED["ai_policy"]] + _overridden(SIGNED["ai_policy"][0], SIGNED["ai_policy_refused"]),
        desktop=lambda a: remote_policy.policy_message(a["user_id"], a["enabled"], a["epoch"]).hex(),
        server=lambda a: server_ai.policy_message(a["user_id"], a["enabled"], a["epoch"]).hex(),
        # An epoch past 2^63 is no Dart int: it never reaches the phone's function.
        phone=True, skip={"phone": lambda a: a["epoch"] >= 2**63}),
    Row("ai_anchor_message",
        [_without(c) for c in SIGNED["ai_anchor"]] + _overridden(SIGNED["ai_anchor"][0], SIGNED["ai_anchor_refused"]),
        desktop=lambda a: remote_policy.anchor_message(a["user_id"], a["anchor"], a["epoch"], a["mac"]).hex(),
        server=lambda a: server_ai.anchor_message(a["user_id"], a["anchor"], a["epoch"], a["mac"]).hex()),
    Row("normalize_username", [{"value": v} for v, _ in FORMATS["normalize_username"]],
        desktop=lambda a: usernames.normalize_username(a["value"]),
        server=lambda a: schemas.normalize_username(a["value"]),
        web=Page("normalizeUsername(c.value)", ("normalizeUsername",)), phone=True),
    Row("password_forms", [{"password": c["password"]} for c in PASSWORDS["cases"]],
        desktop=lambda a: {"canonical": kdf.canonical_password(a["password"]),
                           "forms": kdf.password_forms(a["password"])},
        web=Page("({ canonical: canonicalPassword(c.password), forms: passwordForms(c.password) })",
                 ("canonicalPassword", "passwordForms")),
        phone=True),
    Row("padded_size", [{"n": n} for n, _ in PADDING["padded_size"]],
        desktop=lambda a: padding.padded_size(a["n"]),
        web=Page("paddedSize(c.n)", ("paddedSize",)), phone=True),
    Row("team_log_founder_lineage", [{"bodies": c["bodies"]} for c in TRUST["lineage"]],
        desktop=_lineage,
        web=Page("(({ founderId, known }) => ({ founder_id: founderId, keys: known }))("
                 "webFounderLineage({ records: c.bodies.map(body => ({ body })), team: {} }))",
                 ("webFounderLineage", "hexToBytes")),
        phone=True,
        normal=lambda x: x if x == REFUSED else {"founder_id": x["founder_id"], "keys": sorted(x["keys"])}),
    Row("team_log_trusted", [_without(c) for c in TRUST["trusted"]],
        desktop=_trusted,
        web=Page("(() => { state.confirmedTeamGenesis = c.confirmed_genesis; state.userId = c.user_id;"
                 " state.keypair = c.signing_pk === null ? null"
                 " : { signingPk: hexToBytes(c.signing_pk), encryptionSk: new Uint8Array(32) };"
                 " const sodium = { crypto_scalarmult_base: () => hexToBytes(c.encryption_pk) };"
                 " return webTeamLogTrusted(sodium, { records: c.bodies.map(body => ({ body })),"
                 " team: { genesisHash: c.genesis_hash } }, c.refused ? new Error('refused') : null); })()",
                 ("webTeamLogTrusted", "webFounderLineage", "hexToBytes")),
        phone=True,
        # The desktop always holds its keys and has no state of a refused
        # log; the page and the phone hold no confirmed member fingerprints,
        # and the phone refuses a log before asking.
        skip={"desktop": lambda a: a["refused"] or a["signing_pk"] is None,
              "web": lambda a: bool(a["confirmed_member_keys"]),
              "phone": lambda a: bool(a["confirmed_member_keys"]) or a["refused"]}),
    Row("key_voucher_posters", [_without(c) for c in TRUST["posters"]],
        desktop=_posters,
        web=Page("(() => { state.userId = c.user_id; state.keypair = c.signing_pk === null ? null"
                 " : { signingPk: hexToBytes(c.signing_pk) };"
                 " return webVoucherPosters(c.signer_id, c.signer_key, c.team, c.trusted); })()",
                 ("webVoucherPosters", "hexToBytes"),
                 "globalThis.SezamTeamLog = { teamArgument: team => ({ team }) };"),
        phone=True),
    Row("server_restored_keys_refusal", [_without(c) for c in SERVER["restored_keys"]], server=_restored_keys),
    Row("server_uploader_team_admin", [_uploader_input(c) for c in SERVER["uploader_admin"]], server=_uploader_admin),
    Row("server_revoked_author_refusal", [_revoked_author_input(c) for c in SERVER["revoked_author"]],
        server=_revoked_author),
    Row("server_tree_owner", [_without(c) for c in SERVER["tree_owner"]], server=_tree_owner),
    Row("server_is_below", [_without(c) for c in SERVER["is_below"]], server=_is_below),
    # The server verifies what the core leaves out; one whose signature holds refuses the rotation.
    Row("server_rotation_unvouched", [_without(c) for c in SERVER["unvouched"]], server=_unvouched,
        normal=lambda x: x if x == REFUSED or all(isinstance(i, int) for i in x) else [i["index"] for i in x]),
    # A case carries the labels the server serves on its keys; the core is never given them.
    Row("folder_key", FOLDER_KEY["folder_key"],
        web=lambda cases: _folder_page(cases, "{ key: nearestFolderDekId(c.folder), from_future: false }"),
        core_input=_folder_input),
    Row("folder_key_authors", FOLDER_KEY["key_authors"],
        web=lambda cases: _folder_page(cases, "webKeyAuthors(state.syncObjects, state.userId, c.folders,"
                                              " c.opened ? state.nodes : null).map(s => [...s].sort())"),
        core_input=_folder_input),
    # R12-N1: what a list from 0 left out, kept and named (never deleted).
    # R1 (plan WP2): whether a kept key may open what it sealed. The page
    # asks it with WP8; the phone (WP10, review C11) in key_store.dart.
    Row("held_key_use", [_without(c) for c in KEY_STORE["cases"]] + [_without(c) for c in KEY_STORE["refused"]],
        desktop=lambda a: key_store.held_key_use(a["entry"], a["named"], a["user"]), phone=True),
    Row("not_served", [_without(c) for c in NOT_SERVED["cases"]],
        desktop=lambda a: sync_orphans.not_served(_desktop_rows(a["held"]), set(a["served"])),
        phone=True),
    # R11-P0-1, review 12 N3: what a restored server lost (or holds with
    # other content). The desktop's rows are its sent copies, all its own.
    Row("lost_by_server", [_without(c) for c in LOST["cases"]],
        desktop=lambda a: sync_push.lost_by_server(
            [{**h, "payload_hash": h["hash"]} for h in a["held"]],
            [{**s, "payload_hash": s["hash"], "object_type": "entry"} for s in a["served"]]),
        web=Page("lostByServer(c.held.map(h => ({ ...h, payload_hash: h.hash })),"
                 " c.served.map(s => ({ ...s, payload_hash: s.hash })), o => o.own)", ("lostByServer",)),
        phone=True, skip={"desktop": lambda a: not all(h["own"] for h in a["held"])}),
    # Review 12 recommendation 5: may a pull reply be applied, and where the
    # next pull resumes. The page holds no pending rollback (it asks at once).
    Row("gate", [_without(c) for c in GATE["cases"]],
        desktop=_desktop_gate,
        web=Page("webPullGate(c.checkpoint.seq, c.checkpoint.anchor_token ?? null, c.reply, c.recheck,"
                 " c.reply.gone)", ("webPullGate",)),
        phone=True, skip={"web": lambda a: a["rollback_pending"]},
        normal=lambda x: x["gate"] if isinstance(x, dict) else x),
    Row("next_cursor", [_without(c) for c in CURSOR["cases"]],
        desktop=lambda a: sync_pull.cursor_after(
            a["last_seq"], a["max_commit_seq"], a["gc_floor_seq"], a["head_commit_seq"]),
        web=Page("syncPositionAfter(c.last_seq,"
                 " { responseSeq: c.max_commit_seq, gcFloor: c.gc_floor_seq, headSeq: c.head_commit_seq })",
                 ("syncPositionAfter",)),
        phone=True),
    # SPEC G6. The server asks which numbers it takes; the programs give their
    # numbers, and settle the login record, in the next parts of step 4.1.
    Row("number_allowed", [_without(c) for c in NUMBERS["number_allowed"]],
        server=lambda a: server_sync._number_allowed(a["n"], a["last"])),
    Row("next_number", [_without(c) for c in NUMBERS["next_number"]]),
    Row("login_step", [_without(c, "line") for c in NUMBERS["login_step"]]),
    # R11-P2-6: a server reply's team log head, read from the reply's text.
    Row("team_log_head_in_reply", HEAD_REPLIES,
        web=Page("replyTeamLogHead(parseReply(c.text), c.field)", ("parseReply", "replyTeamLogHead"))),
]

# Operations of the core without a row yet. A row taken out of here is a
# client function run on its vectors; nothing is added here.
NOT_YET = {
    "aad", "account_bundle_decode", "account_bundle_encode", "account_kdf_refusal", "admin_policy_refusal",
    "against_held", "audit_dag", "audit_message", "audit_parse", "audit_payload", "authority_log_admins",
    "authority_personal_tree", "authority_sealing_dek_id", "authority_team_folder_above", "authority_team_key_ids",
    "authority_unauthorized_writes", "authority_write_refusal", "check_state", "current_key", "decide_pulled",
    "decide_pulled_batch", "envelope_valid", "equivocation_warning",
    "is_admin", "is_stale", "is_team_folder", "item_refusal", "key_generation", "key_recipients", "key_ring",
    "key_ring_checks", "key_voucher_canonical", "key_voucher_lists", "key_voucher_message",
    "key_voucher_object_entry", "key_voucher_signed_message", "key_voucher_vouched",
    "may_hold_key", "may_open_superseded", "may_seal", "may_write", "missing_successor", "move_refusal",
    "next_body", "order_pulled", "parents_first", "plan_reapply", "pre_anchor_add",
    "pre_anchor_merge", "pre_anchor_parse", "recovery_key", "recovery_wrap", "rekey_due", "removal_archive_check",
    "removal_archive_id", "removal_archive_messages", "reseal_targets", "resolve_change", "revive_folders",
    "sezam_key_kdf_refusal", "signer_outcomes", "signing_key_retired", "split_for_push", "state_hash", "state_json",
    "superseded_envelope_valid", "team_log_abandoned", "team_log_anchor_pin", "team_log_ask", "team_log_canonical",
    "team_log_change_key", "team_log_empty_state", "team_log_follow_caught_up", "team_log_follow_plan",
    "team_log_follow_served", "team_log_fork", "team_log_fork_follows", "team_log_fork_split", "team_log_fork_take",
    "team_log_free", "team_log_head_check", "team_log_held_genesis", "team_log_load", "team_log_local_refusal",
    "team_log_mismatch_causes", "team_log_new_key_message", "team_log_none_held", "team_log_parse_body",
    "team_log_project", "team_log_readmitted", "team_log_record_hash", "team_log_rejudge", "team_log_replay",
    "team_log_restore_part_end", "team_log_rotated_seals", "team_log_sig_message", "todays_rules_refusal",
    "tombstone_refusal", "version",
}

ROWS = {row.op: row for row in CORE_UNIFICATION}


def _core(row: Row, a: dict):
    try:
        return sync_core.call(row.op, **row.core_input(a))
    except Exception:
        return REFUSED


def _python_side(row: Row, side: str, client: Callable[[dict], object]) -> list[str]:
    """What ``client`` answers otherwise than the core, or answers without asking it."""
    bad = []
    real = sezam_sync_core.call
    skip = row.skip.get(side, lambda a: False)
    ran = 0
    for i, a in enumerate(row.cases):
        if skip(a):
            continue
        asked: list[str] = []

        def call(op, arguments, asked=asked):
            asked.append(op)
            return real(op, arguments)

        sezam_sync_core.call = call
        try:
            got = client(a)
        except Exception:
            got = REFUSED
        finally:
            sezam_sync_core.call = real
        ran += 1
        want = _core(row, a)
        if row.normal(got) != row.normal(want):
            bad.append(f"{row.op} case {i}: the {side} answers {str(got)[:120]}, the core {str(want)[:120]}")
        elif row.op not in asked:
            bad.append(f"{row.op} case {i}: the {side} answers without asking the core")
    if not ran:
        bad.append(f"{row.op}: the {side} ran on no vector")
    return bad


def _page_side(row: Row) -> list[str]:
    page = row.web
    skip = row.skip.get("web", lambda a: False)
    cases = [a for a in row.cases if not skip(a)]
    return _compare(row, "page", cases, page(cases) if callable(page) else _run_page(page, cases))


def _compare(row: Row, side: str, cases: list[dict], out: list[dict]) -> list[str]:
    bad = []
    for i, (a, got) in enumerate(zip(cases, out, strict=True)):
        want = _core(row, a)
        if row.normal(got["answer"]) != row.normal(want):
            bad.append(f"{row.op} case {i}: the {side} answers {str(got['answer'])[:120]}, the core {str(want)[:120]}")
        elif row.op not in got["asked"]:
            bad.append(f"{row.op} case {i}: the {side} answers without asking the core")
    if not cases:
        bad.append(f"{row.op}: the {side} ran on no vector")
    return bad


def _phone_cases(row: Row) -> list[dict]:
    skip = row.skip.get("phone", lambda a: False)
    return [a for a in row.cases if not skip(a)]


def _phone_answers(copy: str | None = None) -> dict:
    """One `flutter test` of mobile/test/core_differential_test.dart for every
    phone row (with ``copy``, that op's function is the test's copy of the rule)."""
    from tests.test_cross_client_password_change import _mobile_build_lock

    flutter = shutil.which("flutter")
    if flutter is None:
        if os.environ.get("SEZAM_REQUIRE_FLUTTER") == "1":
            pytest.fail("flutter is not installed but SEZAM_REQUIRE_FLUTTER=1")
        pytest.skip("flutter is not installed")
    work = Path(tempfile.mkdtemp(prefix="sezam-core-diff-"))
    try:
        given, answers = work / "rows.json", work / "answers.json"
        given.write_text(json.dumps({row.op: _phone_cases(row) for row in CORE_UNIFICATION if row.phone}),
                         encoding="utf-8")
        env = {**os.environ, "SEZAM_CORE_DIFF": str(given), "SEZAM_CORE_DIFF_OUT": str(answers)}
        if copy:
            env["SEZAM_CORE_DIFF_COPY"] = copy
        with _mobile_build_lock():
            proc = subprocess.run(
                [flutter, "test", "--reporter", "expanded", "test/core_differential_test.dart"],
                cwd=ROOT / "mobile", env=env, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=900,
            )
        assert proc.returncode == 0 and answers.is_file(), proc.stdout[-3000:] + proc.stderr[-3000:]
        return json.loads(answers.read_text(encoding="utf-8"))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _phone_side(row: Row, answers: dict) -> list[str]:
    if row.op not in answers["clients"]:
        return [f"{row.op}: mobile/test/core_differential_test.dart has no client function for it"]
    return _compare(row, "phone", _phone_cases(row), answers[row.op])


def _run_page(page: Page, cases: list[dict]) -> list[dict]:
    script = """(() => {
      %s
      let asked = [];
      for (const entry of ['call', 'answer']) {
        const real = globalThis.SezamSyncCore[entry];
        globalThis.SezamSyncCore[entry] = (op, args) => { asked.push(op); return real(op, args); };
      }
      const out = state.cases.map((c) => {
        asked = [];
        let answer;
        try { answer = (%s); } catch (_) { answer = %s; }
        return { answer: answer === undefined ? null : answer, asked: [...new Set(asked)] };
      });
      // ASCII only: the harness reads node's output in the platform's code page.
      return JSON.stringify(out).replace(/[\\u007f-\\uffff]/g,
        (ch) => '\\\\u' + ch.charCodeAt(0).toString(16).padStart(4, '0'));
    })()""" % (page.stubs, page.expression, json.dumps(REFUSED))
    return json.loads(_run_source("\n".join(_function(name) for name in page.functions), script, {"cases": cases}))


SIDES = [pytest.param(row.op, side, id=f"{row.op}-{side}", marks=[requires_node] if side == "web" else [])
         for row in CORE_UNIFICATION for side in ("desktop", "server", "web") if getattr(row, side) is not None]


@pytest.mark.parametrize(("op", "side"), SIDES)
def test_each_client_function_answers_as_the_core_through_the_core(op, side):
    row = ROWS[op]
    bad = _page_side(row) if side == "web" else _python_side(row, side, getattr(row, side))
    assert not bad, f"{len(bad)} of {len(row.cases)}:\n" + "\n".join(bad[:10])


def test_each_phone_function_answers_as_the_core_through_the_core():
    """One flutter run for every row with a phone function."""
    rows = [row for row in CORE_UNIFICATION if row.phone]
    assert len(rows) >= 8
    answers = _phone_answers()
    bad = [b for row in rows for b in _phone_side(row, answers)]
    assert not bad, f"{len(bad)}:\n" + "\n".join(bad[:20])


def test_a_phone_copy_fails():
    row = ROWS["padded_size"]
    bad = _phone_side(row, _phone_answers(copy="padded_size"))
    # Each case: a wrong answer, or a right one without asking the core.
    assert len(bad) == len(_phone_cases(row)), bad


# Proof the ratchet bites: a copy of the rule under another name, on each side.
def _copy_of_normalize_username(value: str) -> str:
    import unicodedata

    return unicodedata.normalize("NFC", value.strip())


def test_a_desktop_copy_under_another_name_fails(monkeypatch):
    row = ROWS["normalize_username"]
    monkeypatch.setattr(usernames, "normalize_username", _copy_of_normalize_username)
    bad = _python_side(row, "desktop", row.desktop)
    # Wrong on some vectors, and right on the rest without asking the core.
    assert any("answers without asking" in b for b in bad), bad
    assert any("the core" in b and "without" not in b for b in bad), bad


def test_a_server_copy_that_agrees_on_every_vector_fails(monkeypatch):
    """A table of the answers: right on every vector, never asking the core."""
    row = ROWS["ai_policy_message"]
    real = server_ai.policy_message
    cached = {}
    for c in row.cases:
        key = (c["user_id"], c["enabled"], c["epoch"])
        try:
            cached[key] = real(*key)
        except ValueError:
            cached[key] = ValueError

    def remembered(user_id, enabled, epoch):
        out = cached[(user_id, enabled, epoch)]
        if out is ValueError:
            raise ValueError("refused")
        return out

    monkeypatch.setattr(server_ai, "policy_message", remembered)
    bad = _python_side(row, "server", row.server)
    assert len(bad) == len(row.cases) and all("without asking" in b for b in bad), bad


# Review 12 recommendation 5: a copy that keeps asking the core (the call
# text the ratchet counts) and decides itself all the same.
def test_a_desktop_gate_that_asks_the_core_and_overrides_it_fails(monkeypatch):
    real = sync_pull.pull_gate

    def overriding(seq, anchor_token, resp, *, rollback_pending, recheck, gone=False):
        verdict = real(seq, anchor_token, resp, rollback_pending=rollback_pending, recheck=recheck, gone=gone)
        return verdict if gone or recheck else "apply"

    monkeypatch.setattr(sync_pull, "pull_gate", overriding)
    bad = _python_side(ROWS["gate"], "desktop", ROWS["gate"].desktop)
    assert any("the desktop answers apply, the core {'gate': 'recheck'}" in b for b in bad), bad


def test_a_desktop_cursor_that_asks_the_core_and_overrides_it_fails(monkeypatch):
    real = sync_pull.cursor_after

    def floor_past_the_head(last_seq, max_seq, gc_floor, head):
        known = real(last_seq, max_seq, gc_floor, head)
        return max(known, gc_floor) if not last_seq else known

    monkeypatch.setattr(sync_pull, "cursor_after", floor_past_the_head)
    bad = _python_side(ROWS["next_cursor"], "desktop", ROWS["next_cursor"].desktop)
    assert bad and all("answers 10, the core 8" in b or "answers 9, the core 3" in b for b in bad), bad


@requires_node
def test_a_page_gate_that_asks_the_core_and_overrides_it_fails():
    row = ROWS["gate"]
    gate = "webPullGate(c.checkpoint.seq, c.checkpoint.anchor_token ?? null, c.reply, c.recheck, c.reply.gone)"
    copy = Row(row.op, row.cases, web=Page(f"(c.recheck || c.reply.gone ? {gate} : ({gate}, 'apply'))",
                                           ("webPullGate",)),
               skip=row.skip, normal=row.normal)
    assert any("the page answers apply" in b for b in _page_side(copy))


def test_a_phone_gate_that_asks_the_core_and_overrides_it_fails():
    bad = _phone_side(ROWS["gate"], _phone_answers(copy="gate"))
    assert any("the phone answers apply" in b for b in bad), bad


@requires_node
def test_a_page_copy_under_another_name_fails():
    row = ROWS["padded_size"]
    copy = Row(row.op, row.cases, web=Page("paddedSize(c.n)", (), "function paddedSize(n) {"
                                          " let size = 32; while (size < n) size *= 2; return size; }"))
    bad = _page_side(copy)
    assert len(bad) == len(row.cases), bad


def test_every_core_operation_has_a_row_or_waits_for_one():
    ops = core_operations()
    assert len(CORE_UNIFICATION) == len(ROWS), "an operation with two rows"
    assert all(row.cases for row in CORE_UNIFICATION)
    assert not set(ROWS) & NOT_YET, set(ROWS) & NOT_YET
    assert set(ROWS) | NOT_YET == ops, {
        "without a row": sorted(ops - set(ROWS) - NOT_YET),
        "no operation of the core": sorted((set(ROWS) | NOT_YET) - ops),
    }
