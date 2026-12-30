"""R13 lost grant D, the two rules on their own: to whom the page seals a key
no envelope brought (webGrantsWithoutKey), and which lost records a device
leaves behind for half a readmit (without_half_readmits, the desktop's and the
page's). The stories: test_r13_grant_key.py, test_r13_grant_key_readmit.py."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from sezam import teamlog
from sezam.vault import unnamed_removal
from sezam.vault.sync_own_keys import OwnKeysMixin
from tests.team_log_vectors import A, B, C, D, F1, K, Log
from tests.test_review_web import _function
from tests.test_team_log_web_rekey import _run, pytestmark  # noqa: F401


def _log(*more) -> Log:
    """Carol was removed (K1 -> K2), the folder re-keyed once more (K3); Bob writes in it."""
    log = Log().genesis().member(B).member(C).key(F1, 0, K[1], None).access(F1, B, "write").access(F1, C, "read") \
        .remove(C).key(F1, 1, K[2], K[1]).key(F1, 2, K[3], K[2])
    for step in more:
        step(log)
    return log


PAGE = """
    const [K2, K3, K4] = KEYS;
    state.supersededDeks = { [ids.K1]: state.deks[ids.K1], [K2]: new Uint8Array(32).fill(2) };
    state.deks = { ...state.deks, [K3]: new Uint8Array(32).fill(3), [K4]: new Uint8Array(32).fill(4) };
    const key = n => new Uint8Array(32).fill(n);
    const objects = {};
    const put = o => { objects[o.id] = o; return o; };
    const byCarolsRemoval = removalArchiveId(K2, key(2), ids.C, sodium);
    const archive = put(rec(byCarolsRemoval, 'dek_archive', K2, ids.A, null));
    put(rec(generateULID(), 'dek_archive', K3, ids.A, null));
    put(rec(K2, 'dek', ids.F1, ids.A, null, { scope: 'folder' }));
    put(rec(K3, 'dek', ids.F1, ids.A, null, { scope: 'folder' }));
    put(env('OLD', K2, ids.B, 'write'));
    state.syncObjects = objects;
    const retag = (n, id) => put(rec(removalArchiveId(id, key(n), ids.B, sodium), 'dek_archive', id, ids.A, null));
    CASE;
    return webGrantsWithoutKey(state.teamLog, sodium).map(g => [g.dek_id, g.user_id, g.level, g.encryption_pk]);
"""


def _seals(case: str = "", log: Log | None = None, me=A) -> list:
    functions = "\n".join(_function(name) for name in (
        "webGrantsWithoutKey", "webArchiveOf", "webKeysPassedOver", "webLostSuccessors", "removedByArchive"))
    script = functions + PAGE.replace("KEYS", json.dumps([K[2], K[3], K[4]])).replace("CASE", case)
    return _run(script, log or _log(), me=me)


TO_BOB = [[K[3], B.uid, "write", B.epk]]


@pytest.mark.parametrize("case", [
    "",
    "put(env('LOWER', K3, ids.B, 'read'))",  # the log says 'write'
    "put(env('GONE', K3, ids.B, 'write')).is_deleted = 1",
    "put(env('CAROLS', K3, ids.C, 'write'))",
    # A key of another folder says nothing of this one, nor does one the page cannot open.
    "put(rec(K4, 'dek', ids.OTHER, ids.A, null)); retag(4, K4)",
    "put(rec(K4, 'dek', ids.F1, ids.A, null)); retag(4, K4); delete state.deks[K4]",
])
def test_a_member_with_no_key_at_the_logs_level_gets_one(case):
    assert _seals(case) == TO_BOB


@pytest.mark.parametrize("case", [
    pytest.param("put(env('HIS', K3, ids.B, 'write'))", id="he has it"),
    pytest.param("retag(2, K2)", id="a logged re-key removed him"),
    pytest.param("put(rec(K4, 'dek', ids.F1, ids.A, null)); retag(4, K4)", id="so did one the log does not name"),
    pytest.param("delete objects[archive.id]", id="an archive is not here"),
    pytest.param("archive.is_deleted = 1", id="it is deleted"),
    pytest.param("archive.signer = ids.B", id="somebody else signed what stands for it"),
    pytest.param("delete state.supersededDeks[K2]", id="its key is not here"),
    pytest.param("webTeamLogTrusted = () => false", id="the log is not confirmed"),
])
def test_nobody_gets_one_where(case):
    assert _seals(case) == []


OPENS = """
    unwrapDEK = bytes => { if (!bytes.length) throw new Error('empty'); return Uint8Array.from(bytes); };
    const opens = (id, n, signer = ids.A) => put(rec(generateULID(), 'dek_archive', id, signer, null,
                                                     { payload: Buffer.from(key(n)).toString('base64') }));
    const lose = id => { delete state.deks[id]; delete state.supersededDeks[id];
                         for (const o of Object.values(objects)) if (o.parent_ref === id) delete objects[o.id]; };
"""


@pytest.mark.parametrize("case, sealed", [
    ("lose(K2); opens(K3, 1)", True),
    ("lose(K2)", False),  # K3's archive says nothing of K1
    ("lose(K2); opens(K3, 1, ids.B)", False),  # not by who made K3
    ("lose(K2); opens(K3, 1).is_deleted = 1", False),
    ("lose(K2); opens(K3, 1); retag(3, K3)", False),  # the key made from K1 is that of his removal
    ("lose(K2); lose(K3); opens(K4, 1)", True),
    ("lose(K3); opens(K4, 2)", True),
    ("lose(K3); opens(K4, 2); delete objects[archive.id]", False),  # K2's own archive is not passed over
])
def test_a_key_the_server_lost_and_the_next_passed_over_holds_nobodys_key_back(case, sealed):
    """int10-d (restore-2): K3 (or K4) was made from a key before the lost one."""
    log, current = (_log(lambda log: log.key(F1, 3, K[4], K[3])), K[4]) if "K4" in case else (_log(), K[3])
    assert _seals(OPENS + case, log=log) == ([[current, B.uid, "write", B.epk]] if sealed else [])


@pytest.mark.parametrize("case, sealed", [
    ("archive.signer = ids.D", True),
    ("", True),  # I15: Dan's key and archive are lost, and this account's desktop sent them again
    ("archive.signer = ids.B", False),
    ("retag(2, K2)", False),
    ("lose(K2); lose(K3); opens(K4, 1)", True),  # K4 is Dan's too, sent again; made from K1
    ("lose(K2); lose(K3); opens(K4, 1, ids.B)", False),
])
def test_a_former_admins_archive_counts_when_this_account_sent_it_again(case, sealed):
    """Dan was the admin, removed Carol (K2) and, once more the admin, made K4."""
    def role(log, new, old, by):
        log.add("member.role", by, {"user_id": new.uid, "role": "admin"})
        log.add("member.role", by, {"user_id": old.uid, "role": "member"})
    log = Log().genesis().member(B).member(C).member(D).key(F1, 0, K[1], None).access(F1, B, "write")
    role(log, D, A, A)
    log.remove(C, by=D).key(F1, 1, K[2], K[1], by=D)
    role(log, A, D, D)
    log.key(F1, 2, K[3], K[2])
    if "K4" in case:
        role(log, D, A, A)
        log.key(F1, 3, K[4], K[3], by=D)
        role(log, A, D, D)
    assert _seals(OPENS + case, log=log) == ([[K[4] if "K4" in case else K[3], B.uid, "write", B.epk]] if sealed else [])


@pytest.mark.parametrize("links, removed", [
    ({"K1": ["K3"]}, False),  # the server lost K2, K3 was made from K1
    ({"K1": ["K2"], "K2": ["K3"]}, False),
    ({}, True),
    ({"K1": ["K2"]}, True),
    ({"K2": ["K3"]}, True),  # K2's own archive is not passed over
    ({"K1": ["other"], "other": ["K3"]}, True),
])
def test_a_key_passed_over_counts_as_no_hidden_removal_on_the_desktop(links, removed):
    device = SimpleNamespace(
        _db=SimpleNamespace(fetchall=lambda _sql: []),
        _dek_mgr=SimpleNamespace(removed_from=lambda _key, _user: False,
                                 _successor_links=lambda key: [(new, "archive") for new in links.get(key, [])]))
    state = SimpleNamespace(folders={F1: [(key, A.uid) for key in ("K1", "K2", "K3")]})
    assert OwnKeysMixin._removed_before(device, state, F1, B.uid) is removed


def test_only_the_admin_seals_and_never_to_itself():
    dan = _log(lambda log: log.member(D).access(F1, D, "read"))
    assert _seals(log=dan) == [*TO_BOB, [K[3], D.uid, "read", D.epk]]
    assert _seals("webTeamLogTrusted = () => true", log=dan, me=B) == []
    assert _seals(log=_log(lambda log: log.access(F1, A, "write"))) == TO_BOB


def test_nothing_is_sealed_while_the_folder_waits_for_a_re_key_or_to_one_the_log_removed_once():
    assert _seals(log=_log(lambda log: log.access(F1, B, "read"))) == []
    # Removed and let in again; no archive carries his tag.
    again = _log(lambda log: log.remove(B).member(B).key(F1, 3, K[5], K[3]).access(F1, B, "write"))
    k5 = json.dumps(K[5])
    assert _seals(f"state.deks[{k5}] = key(5); put(rec(generateULID(), 'dek_archive', {k5}, ids.A, null))",
                  log=again) == []


def _on(kept: Log, *steps) -> list[dict]:
    log = Log()
    for record in kept.records:
        log._push(record)
    for step in steps:
        step(log)
    return log.records


def _left_out(side: str, mine: list[dict], served: list[dict]) -> list[int]:
    if side == "desktop":
        left = unnamed_removal.without_half_readmits(mine, served)
    else:
        left = _run("return TL.withoutHalfReadmits(" + json.dumps(mine) + ", " + json.dumps(served) + ", sodium);",
                    _log())
    return [at for at, record in enumerate(mine) if record not in left]


@pytest.mark.parametrize("side", ["desktop", "page"])
@pytest.mark.parametrize("steps, out", [
    pytest.param([], [], id="shorter only"),
    pytest.param([lambda log: log.access(F1, C, "write")], [], id="neither half"),
    pytest.param([lambda log: log.access(F1, C, "write").remove(B)], [4, 6, 7], id="removed there"),
    pytest.param([lambda log: log.access(F1, C, "write").remove(B).member(B)], [], id="both halves"),
])
def test_only_a_readmit_the_server_halves_is_left_behind(side, steps, out):
    """Lost: Bob's grant (4), Carol's (5), Bob's readmit (6, 7), his grant again (8)."""
    kept = Log().genesis().member(B).member(C).key(F1, 0, K[1], None)
    mine = _on(kept, lambda log: log.access(F1, B, "write").access(F1, C, "read").remove(B).member(B)
               .key(F1, 1, K[2], K[1]).access(F1, B, "read"))
    assert _left_out(side, mine, _on(kept, *steps)) == out


def _moot(side: str, mine: list[dict], served: list[dict]) -> list[int]:
    if side == "desktop":
        moot = unnamed_removal.moot(mine, served)
    else:
        moot = _run("return [...TL.forkRemovals(" + json.dumps(mine) + ", " + json.dumps(served) +
                    ", ids.A, sodium).moot];", _log())
    return [at for at, record in enumerate(mine) if teamlog.record_hash(record) in moot]


@pytest.mark.parametrize("side", ["desktop", "page"])
def test_only_a_readmit_cut_at_the_fork_is_a_removal_made_there(side):
    """Kept: Bob's removal. Lost: what gave him something, by one append with
    it (his member.add is the next record), or as a change of its own."""
    kept = _log(lambda log: log.member(D).remove(B))
    served = _on(kept, lambda log: log.access(F1, D, "read"))
    first = len(kept.records)
    again = _on(kept, lambda log: log.member(B).access(F1, D, "write").access(F1, B, "write"))
    assert _moot(side, again, served) == [first, first + 2]
    for apart in (lambda log: log.access(F1, D, "write").member(B), lambda log: log.member(C).member(B)):
        assert _moot(side, _on(kept, apart), served) == []
    # A member of another log, and a log that lost nothing.
    assert _moot(side, again, Log().genesis(B).records) == []
    assert _moot(side, served, served) == []
