"""R18-L9 (review f474fc4, deep case 7), web: the admin invites after the
server lost its team log.

With other accounts and no log the server takes nobody as the admin (S6,
INV-1), so "Invite" showed a raw 403 "Admin required" until a pull put the
log back. The admin's browser holds the log: on that refusal it puts it back
(INV-7, the pull's own restore) and invites under it; a log it refuses is the
answer shown instead.
"""

from __future__ import annotations

from tests import test_team_log_web_pull as pull
from tests.team_log_vectors import B, C, F1, K, Log
from tests.test_review_web import pytestmark  # noqa: F401

LOG = Log().genesis().member(B).member(C).key(F1, 0, K[1], None).access(F1, B, "write")

SCRIPT = """(async () => {
    globalThis.webSyncTail = Promise.resolve();
    globalThis.webSyncSharedRuns = new Set();
    window.location = { origin: 'https://sync.invalid', pathname: '/' };
    ensureSodium = async () => sodium;
    t = (key, args) => args?.error || key;
    let link = null, alerted = null;
    showInviteModal = (_token, value) => { link = value; };
    alert = message => { alerted = message; };
    state.userId = ids.A;
    state.teamLog = { records: RECORDS, team: teamOf(RECORDS) };
    state.confirmedTeamGenesis = state.teamLog.team.genesisHash;
    let serverRecords = SERVED.slice();
    const calls = [];
    apiFetch = async (url, opts) => {
        calls.push(url);
        if (url === '/api/users/invite') {
            if (serverRecords.length < RECORDS.length) {
                const err = new Error('no team log'); err.status = 409; err.code = 'team_log_required'; throw err;
            }
            return { invitation_token: 'tok' };
        }
        if (url === '/api/team-log/restore') {
            serverRecords = serverRecords.concat(opts.body.records);
            return { records: [], head: head(serverRecords) };
        }
        const since = Number(/since=(-?\\d+)/.exec(url)[1]);
        return { records: serverRecords.slice(since + 1, since + 3),
                 head: serverRecords.length ? head(serverRecords) : null };
    };
    await handleInviteUser();
    return { link, alerted, calls, back: serverRecords.length, want: state.teamLog.team.genesisHash };
})()"""


def _invite(served: Log):
    names = ["handleInviteUser", "withWebSyncLock", "webTeamLogRefusal", "webLocalTeamLogRefusal"]
    saved = pull.FUNCTIONS
    pull.FUNCTIONS = saved + [n for n in names if n not in saved]
    try:
        return pull._run(SCRIPT, LOG, served=served)
    finally:
        pull.FUNCTIONS = saved


def test_the_admin_browser_puts_the_lost_log_back_and_invites():
    result = _invite(Log())
    assert result["alerted"] is None, result
    assert result["link"] == f"https://sync.invalid/?invite=tok#g={result['want']}"
    assert result["back"] == len(LOG.records)
    assert result["calls"].count("/api/users/invite") == 2
    assert "/api/team-log/restore" in result["calls"]


def test_a_log_the_browser_refuses_is_the_answer_not_admin_required():
    other = Log().genesis(C)
    result = _invite(other)
    assert result["link"] is None
    assert result["alerted"].startswith("TEAM LOG MISMATCH"), result
    assert "/api/team-log/restore" not in result["calls"]
