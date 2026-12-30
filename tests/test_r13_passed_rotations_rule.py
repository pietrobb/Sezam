"""I20, the rule on its own (tests/vectors/team_log_passed_rotations.json):
what each client asks the core about a fork whose two sides took different
identity rotations, and what a lying server gets from it.
The stories: tests/test_r13_fork_over_passed_rotations.py; the phone runs the
same file in mobile/test/team_log_passed_rotations_vectors_test.dart."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from sezam import teamlog as tl
from sezam.vault import sync_core, team_log_fork, team_log_withdrawn
from sezam.vault.team_log_local import TeamLogMismatch
from tests.node_support import node_problem
from tests.phone_device import flutter
from tests.team_log_fork_vectors import _base
from tests.team_log_passed_rotation_vectors import (
    K1, K2, K3, K4, K5, VECTORS_PATH, _on, _role_to_bob, build_vectors, dump,
)
from tests.team_log_vectors import A, B
from tests.test_cross_client_password_change import _phone as flutter_test
from tests.test_r16_fork_following import _device, _head, _web_run
from tests.test_review_web import _run_source
from tests.test_team_log_web_pull import TEAMLOG_JS

CASES = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))["cases"]
needs_node = pytest.mark.skipif(node_problem() is not None, reason="node is needed for the page")


def test_the_builder_still_gives_the_file():
    assert dump(build_vectors()) == VECTORS_PATH.read_text(encoding="utf-8")


def _split(case: dict) -> dict:
    asked = case["expect"]
    got = sync_core.call(
        "team_log_fork_split", local=case["local"], served=asked["served"], user_id=case["user_id"],
        held_keys=asked["held_keys"], withdrawn=asked["withdrawn"], given_up=asked["moot"])
    if "missing" in got:  # follow_fork: a moot one is not made again
        got["missing"] = [seq for seq in got["missing"] if tl.record_hash(case["local"][seq]) not in asked["moot"]]
    return {k: v for k, v in got.items() if k != "relink"}


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_what_the_desktop_asks_and_what_the_core_answers(case):
    asked = team_log_fork.passed_rotations(
        case["local"], case["served"], tl.replay(case["local"]), tl.replay(case["served"]), case["user_id"],
        case["held_keys"], frozenset(case["withdrawn"]))
    assert {
        "moot": sorted(asked["moot"]), "served": [tl.record_hash(r) for r in asked["served"]],
        "held_keys": asked["held"], "withdrawn": sorted(asked["withdrawn"]),
    } == case["expect"]
    assert _split({**case, "expect": {**case["expect"], "served": asked["served"]}}) == case["then"]


@needs_node
def test_the_page_asks_the_same():
    got = _run_source(TEAMLOG_JS, """(async () => {
        const TL = globalThis.SezamTeamLog;
        const out = {};
        for (const c of %s) {
            const asked = TL.passedRotations(c.local, c.served, TL.replay(c.local, sodium), TL.replay(c.served, sodium),
                                             c.user_id, c.held_keys, new Set(c.withdrawn), sodium);
            out[c.name] = { moot: [...asked.moot].sort(), served: asked.served.map(r => TL.recordHash(r, sodium)),
                            held_keys: asked.held, withdrawn: [...asked.withdrawn].sort() };
        }
        return out;
    })()""" % json.dumps(CASES))
    assert got == {c["name"]: c["expect"] for c in CASES}


# ── The desktop's and the page's pull go by it ──


def _keys_of(case: dict):
    """The device's account with the keys it holds (test_r16_fork_following._device)."""
    signing, encryption = case["held_keys"]
    return SimpleNamespace(uid=case["user_id"], name="device", sk=A.sk, spk=signing, epk=encryption)


def _made_again(case: dict) -> list[str]:
    bodies = [tl.parse_body(r["body"]) for r in case["local"]]
    return [body["type"] for body in bodies if body["seq"] in case["then"].get("missing", [])]


def _outcome(case: dict, follow) -> None:
    refusal = case["then"].get("refusal")
    if refusal is None:
        follow()
        return
    with pytest.raises(TeamLogMismatch) as refused:
        follow()
    assert refusal in str(refused.value)


@pytest.mark.parametrize("case", [c for c in CASES if c["held_keys"]], ids=lambda c: c["name"])
def test_a_desktops_pull_follows_or_refuses(tmp_path, monkeypatch, case):
    asked = []

    def call(name, **given):
        if name == "team_log_fork_split":
            asked.append(given["held_keys"])
        return sync_core.call(name, **given)

    monkeypatch.setattr(team_log_fork, "sync_core", SimpleNamespace(call=call))
    device = _device(tmp_path, _keys_of(case), case["local"], case["served"])
    try:
        team_log_withdrawn.withdraw(device._db, case["withdrawn"])
        again = _made_again(case)
        if "member.keys" in again:  # only for the change that signs in with the keys the server is on
            end, held_keys = tl.replay(case["served"]).members[case["user_id"]].signing_pk, device._keypair
            for old in (None, K5.spk, end):
                device._linked_to = old and held_keys
                device._keypair = held_keys if old is None else SimpleNamespace(
                    signing_pk=bytes.fromhex(old), encryption_pk=held_keys.encryption_pk)
                if old != end:
                    with pytest.raises(TeamLogMismatch):
                        device._sync_team_log(_head(case["served"]))
        _outcome(case, lambda: device._sync_team_log(_head(case["served"])))
        held = [row["hash"] for row in device._db.fetchall("SELECT hash FROM team_log ORDER BY seq")]
        kept = "local" if "refusal" in case["then"] else "served"
        assert held == [tl.record_hash(r) for r in case[kept]]
        # The rotation is not in the queue: the change signs it (identity_record).
        assert [kind for kind, _ in device.pending_team_changes()] == [k for k in again if k != "member.keys"]
        # The core is asked with the keys the rule gives, as the page and the phone ask it.
        assert asked[-1] == case["expect"]["held_keys"]
    finally:
        device._db.close()


PAGE = """
    const store = new Map();
    idbKeysRequest = async (mode, op) => op({
        get: id => store.get(id), put: row => { store.set(row.id, row); },
    });
    state.kek = new Uint8Array(32).fill(7);
    state.sessionSerial = 1;
    t = (key, params) => `${key} ${JSON.stringify(params || {})}`;
    remakeWebLostTeamChanges = async (bodies, records, team) => ({ records, team });
    const out = {};
    for (const c of CASES) {
        store.clear();
        state.userId = c.user_id;
        webHeldTeamKeys = () => c.held_keys;
        const ledger = await loadWebTeamLedger(sodium);
        c.withdrawn.forEach(hash => ledger.withdrawn.add(hash));
        await saveWebTeamLedger(ledger, sodium);
        apiFetch = async url => {
            const since = Number(/since=(-?\\d+)/.exec(url)[1]);
            return { records: c.served.slice(since + 1, since + 3) };
        };
        try {
            const got = await syncWebTeamLog(head(c.served), { records: c.local, team: teamOf(c.local) }, null, sodium);
            out[c.name] = got.team.headHash === teamOf(c.served).headHash;
        } catch (err) { out[c.name] = err.message; }
    }
    return out;
"""


@needs_node
def test_the_pages_pull_follows_or_refuses():
    got = _web_run(PAGE.replace("CASES", json.dumps(CASES)), _base())
    for case in CASES:
        refusal = case["then"].get("refusal")
        if "member.keys" in _made_again(case):
            refusal = "MISMATCH"  # a page keeps no unsent rotation: it follows once it signed in again
        assert got[case["name"]] is True if refusal is None else refusal in got[case["name"]], (case["name"], got)


# ── A server that lies ──


def _way(*rotations, then=()):
    """The admin's rotations ``(new, signer, prover)`` on the shared records, as
    somebody signs them who holds the keys of ``signer`` and ``prover``."""
    log = _base()
    for new, signer, prover in rotations:
        proof = prover.sk.sign(tl.new_key_message(log.state.head_hash, A.uid, new.spk, new.epk)).signature.hex()
        log.add("member.keys", A, {"user_id": A.uid, "signing_pk": new.spk, "encryption_pk": new.epk,
                                   "new_key_sig": proof}, signer=signer)
        if log.state is None:
            return log
        for step in then if new is not K3 else ():
            step(log, new)
    return log


@pytest.mark.parametrize("name, served", [
    # Who stole K1 rotates to a key of theirs, takes the role for Bob and wants to end on K3.
    ("the last step proved by the thief", _way((K4, K1, K4), (K3, K4, K4), then=[_role_to_bob])),
    ("the link this device signed, moved", None),
    ("the thief's keys at the end", _way((K2, K1, K2), (K4, K2, K4))),
    ("the role under the thief's keys", _way((K4, K1, K4), then=[_role_to_bob])),
])
def test_nobody_without_the_last_keys_puts_a_step_in(tmp_path, name, served):
    """The proof of the last keys covers the hash of all before them, so a
    way to K3 with a step in it is one a holder of K3 made."""
    link = _on(_base(), K3).records
    records = served.records if served else [*_way((K4, K1, K4)).records, link[3]]
    holder = SimpleNamespace(uid=A.uid, name="device", sk=A.sk, spk=K3.spk, epk=K3.epk)
    device = _device(tmp_path, holder, link, records)
    try:
        # What the server says of its head; the records do not have to replay.
        last = records[-1]
        head = {"genesis_hash": tl.replay(link).genesis_hash, "seq": len(records) - 1, "hash": tl.record_hash(last)}
        with pytest.raises(TeamLogMismatch):
            device._sync_team_log(head)
        assert [row["hash"] for row in device._db.fetchall("SELECT hash FROM team_log ORDER BY seq")] == [
            tl.record_hash(r) for r in link]
        assert not tl.is_admin(device.team_state(), B.uid)
    finally:
        device._db.close()


def test_a_removal_is_made_again_on_the_older_log_and_nothing_is_given_back(tmp_path):
    """A server that serves the desktop's older log in place of the laptop's,
    where Bob was removed since: the laptop follows the way to K3 and removes
    him again; the keys and the access of its own log are not taken back."""
    link = _on(_base(), K3, then=[lambda log, key: log.add("member.remove", A, {"user_id": B.uid}, signer=key)])
    served = _on(_base(), K2, K3)
    device = _device(tmp_path, SimpleNamespace(uid=A.uid, name="device", sk=A.sk, spk=K3.spk, epk=K3.epk),
                     link.records, served.records)
    try:
        device._sync_team_log(_head(served.records))
        assert [(kind, data["user_id"]) for kind, data in device.pending_team_changes()] == [
            ("member.remove", B.uid)]
    finally:
        device._db.close()


@pytest.mark.skipif(flutter() is None, reason="needs Flutter")
def test_the_phone_asks_the_same_and_its_pull_goes_by_it(tmp_path):
    flutter_test("http://127.0.0.1:9", tmp_path, {}, {}, "test/team_log_passed_rotations_vectors_test.dart")
