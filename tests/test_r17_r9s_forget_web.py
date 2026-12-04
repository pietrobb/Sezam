"""Review c02cc47 R17-R9s T2, web (capability review 719): after "Forget the
pinned team log" and a reload, before any pull, the browser holds no log and
pins none. Read as "no log ever", webIsAdmin took the server's unsigned
is_admin and webLocalTeamLogRefusal let every team operation go the pre-log
way, while the desktop and the phone refuse (left_earlier_log). The rule is the
core's (team_log_none_held) on all three; a call that asks the server leaves
it to the pull's follow plan, the way to the team's new log.
"""

from __future__ import annotations

from tests.test_review_web import _function, _run_source, pytestmark  # noqa: F401

ME = "01ME000000000000000000000A"
LEFT = "b" * 64


def _after_forget(forgotten: list[str]):
    state = {
        "userId": ME,
        "isAdmin": True,
        "teamLog": None,
        "teamLogRefusal": None,
        "teamLogDamaged": None,
        "confirmedTeamGenesis": None,
        "syncCheckpoint": {"team_log": None},
        "keypair": {"confirmedGenesis": None},
        "forgottenTeamGenesis": forgotten,
    }
    script = """(() => {
        const local = webLocalTeamLogRefusal();
        const asking = webLocalTeamLogRefusal(true);
        return { admin: webIsAdmin(), lone: webLoneAccountWithoutLog(), cause: local?.teamLogCause ?? null,
                 message: local?.message ?? null, asking: asking?.teamLogCause ?? null };
    })()"""
    return _run_source(
        "\n".join(_function(name) for name in (
            "webIsAdmin", "webLocalTeamLogRefusal", "webLoneAccountWithoutLog", "webPinnedTeamGenesis")),
        script,
        state,
    )


def test_a_browser_that_left_a_log_falls_back_to_no_server_flag():
    result = _after_forget([LEFT])
    assert result["admin"] is False
    assert result["lone"] is False
    assert result["cause"] == "left_earlier_log"
    assert (
        "this browser holds no team log and left an earlier team log"
        in result["message"]
    )
    # The pull and the forget ask the server: its follow plan judges this case.
    assert result["asking"] is None


def test_a_browser_that_never_held_a_log_keeps_the_servers_role():
    # S6.3/S6.4: without a log nobody is the team's admin; the server's role
    # counts only as the lone account's, for the calls the server decides.
    assert _after_forget([]) == {
        "admin": False,
        "lone": True,
        "cause": None,
        "message": None,
        "asking": None,
    }
