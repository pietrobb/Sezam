"""Review 3 of d14-tl (non-blocking): the page's "Follow the server's team
log" is offered only for a fork refused for a lost change of another account
that its author may make again, as the desktop's follow-server. A fork the
page refuses for anything else (here: its own record that names keys this
browser does not hold) names no such way out, and Team trust's follow gives
nothing up: the core would refuse it anyway, but the page claims the guard.
"""

from __future__ import annotations

import json

import pytest

from tests.node_support import node_problem
from tests.team_log_fork_vectors import VECTORS_PATH, _base
from tests.test_r16_fork_following import _web_run

VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

SCRIPT = """
    const store = new Map();
    idbKeysRequest = async (mode, op) => op({
        get: id => store.get(id), put: row => { store.set(row.id, row); },
    });
    state.kek = new Uint8Array(32).fill(7);
    state.userId = CASE.user_id;
    state.sessionSerial = 1;
    t = (key, params) => `${key} ${JSON.stringify(params || {})}`;
    const held = RECORDS.concat(CASE.lost);
    const serverRecords = RECORDS.concat(CASE.theirs);
    apiFetch = async url => {
        const since = Number(/since=(-?\\d+)/.exec(url)[1]);
        return { records: serverRecords.slice(since + 1, since + 3) };
    };
    let refusal = null;
    try {
        await syncWebTeamLog(head(serverRecords), { records: held, team: teamOf(held) }, null, sodium);
    } catch (err) { refusal = err; }
    webTeamLogRefusal = async () => refusal;
    let follow = null;
    try { follow = await followWebServerTeamLogLocked('00', 1, sodium); } catch (err) { follow = err.message; }
    const ledger = await loadWebTeamLedger(sodium);
    return { refused: refusal && refusal.message, offer: refusal && (refusal.teamLogFollowServer || null),
             follow, given_up: [...ledger.givenUp] };
"""


def _page(name: str) -> dict:
    case = next(c for c in VECTORS["cases"] if c["name"] == name)
    import tests.test_team_log_web_pull as pull

    saved = list(pull.FUNCTIONS)
    pull.FUNCTIONS[:] = saved + [n for n in ("followWebServerTeamLogLocked",) if n not in saved]
    try:
        return _web_run(SCRIPT.replace("CASE", json.dumps(case)), _base())
    finally:
        pull.FUNCTIONS[:] = saved


@pytest.mark.skipif(node_problem() is not None, reason="node is needed for app.js")
def test_a_fork_refused_for_its_own_record_offers_no_follow_server():
    got = _page("rotation_to_keys_nobody_holds")
    assert "names keys this device does not hold" in (got["refused"] or ""), got
    assert got["offer"] is None and "Follow the server's team log" not in got["refused"], got
    assert got["follow"].startswith("team.follow_server_not_offered"), got
    assert got["given_up"] == [], got


@pytest.mark.skipif(node_problem() is not None, reason="node is needed for app.js")
def test_a_fork_refused_for_a_lost_change_of_another_account_offers_it():
    """The control: the same page offers it for the case it is for."""
    got = _page("member_before_the_admin_made_it_again")
    assert "once its author makes that change again" in (got["refused"] or ""), got
    assert got["offer"] is not None and "Follow the server's team log" in got["refused"], got
    assert got["follow"].startswith("team.follow_server_mismatch"), got  # '00' is no head admin's
    assert got["given_up"] == [], got
