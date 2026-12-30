"""Review c78fd19 (medium), web: a browser pinned to a team log the server lost
for good leaves it ("Team trust -> Forget the pinned team log") after typing
the pinned genesis, and then follows the server's log as a new one.
"""

from __future__ import annotations


from tests.page_left_a_log import OLD, _run
from tests.test_review_web import _function, _run_source, pytestmark  # noqa: F401

def test_a_browser_leaves_a_lost_log_and_follows_the_new_one():
    result = _run("""
        const before = await pull();
        const refused = [];
        for (const typed of ['', want.slice(0, 15), fresh.genesisHash.slice(0, 16), 'f'.repeat(64)]) {
            refused.push(await forget(typed));
        }
        // Review e443cbc H2: queued work is exported and dropped once asked;
        // declined, nothing changes.
        state.outboxOps = [{ op: 'x' }];
        window = { confirm: () => false };
        const unsent = await forget(want.slice(0, 16));
        state.outboxOps = [];
        const stillPinned = webPinnedTeamGenesis();
        const left = await forget(want.slice(0, 16).toUpperCase());
        const reloaded = await loadSyncCheckpoint(sodium);
        return { before, refused, unsent, stillPinned, left, after: await pull(),
                 confirmed: await loadConfirmedTeamGenesis(sodium),
                 forgotten: await loadForgottenTeamGenesis(sodium),
                 checkpointLog: reloaded.team_log, pins: webPinnedTeamGenesis() };
    """)
    assert result["before"].startswith("TEAM LOG MISMATCH") and "Forget the pinned team log" in result["before"]
    assert all(r.startswith("team.forget_typed") for r in result["refused"]), result["refused"]
    assert result["unsent"] == "team.forget_unsent"
    want = OLD.state.genesis_hash
    assert result["stillPinned"] == [want]
    assert result["left"] == [want]
    assert result["after"] is True
    assert result["confirmed"] is None and result["checkpointLog"] is None
    assert result["forgotten"] == [want] and result["pins"] == []


def test_the_account_bundle_does_not_pin_a_forgotten_log_again_until_confirmed():
    result = _run("""
        await pull();  // the server serves the team's new log: the old one is lost
        await forget(want);
        state.keypair.confirmedGenesis = want;  // the server's account bundle still names it
        await importAccountTeamAnchor(sodium);
        const afterImport = { confirmed: await loadConfirmedTeamGenesis(sodium),
                              keypair: state.keypair.confirmedGenesis };
        await saveConfirmedTeamGenesis(want, sodium);  // the user confirms it again (invitation, founder)
        return { afterImport, confirmed: await loadConfirmedTeamGenesis(sodium),
                 forgotten: await loadForgottenTeamGenesis(sodium) };
    """)
    want = OLD.state.genesis_hash
    assert result["afterImport"] == {"confirmed": None, "keypair": None}
    assert result["confirmed"] == want and result["forgotten"] == []
