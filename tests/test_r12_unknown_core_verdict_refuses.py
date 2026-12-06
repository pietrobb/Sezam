"""Review 12 of d70aba5 (low): the server took a verdict of the core it did
not know.

``_refuse_restored_keys`` refused only on "keys" and "admin_only"; a core
that answers anything else (a newer refusal, a typo, a wrong build of
sezam_sync_core) let the restore through. ``_uploader_team_admin`` took any
truthy answer as "the team admin". An answer the server does not know must
refuse, never allow.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from server.app import personal_tree, team_log
from server.app.errors import ApiError

BODY = {"type": "member.add", "author": "a", "data": {"user_id": "m", "signing_pk": "1", "encryption_pk": "2"}}


def _restore(monkeypatch, verdict):
    monkeypatch.setattr(team_log, "core_rule", lambda op, **a: verdict)

    async def user_row(cur, member_id, *, lock=True):
        return ("active", 0, b"\x01", b"\x02")

    monkeypatch.setattr(team_log, "_user_row", user_row)
    current = SimpleNamespace(members={"m": SimpleNamespace(signing_pk="1", encryption_pk="2", active=True)})
    return asyncio.run(team_log._refuse_restored_keys(
        None, SimpleNamespace(members={}), [BODY], [{"admin": False}], current,
        uploader_team_admin=True, lock=True))


@pytest.mark.parametrize("verdict", ["rotation", "", "KEYS", 1, True, ["keys"]])
def test_a_restore_with_an_unknown_verdict_is_refused(monkeypatch, verdict):
    with pytest.raises(ApiError) as refused:
        _restore(monkeypatch, verdict)
    assert refused.value.status_code == 400


def test_the_known_verdicts_still_decide(monkeypatch):
    assert _restore(monkeypatch, None) is None
    with pytest.raises(ApiError) as refused:
        _restore(monkeypatch, "admin_only")
    assert refused.value.status_code == 403


@pytest.mark.parametrize("answer", [1, "true", "yes", [True], {"admin": True}])
def test_only_true_makes_the_uploader_the_team_admin(monkeypatch, answer):
    monkeypatch.setattr(team_log, "core_rule", lambda op, **a: answer)
    assert team_log._uploader_team_admin(("active", 1, None, None), None, None, "u") is False


def test_true_still_does(monkeypatch):
    monkeypatch.setattr(team_log, "core_rule", lambda op, **a: True)
    assert team_log._uploader_team_admin(("active", 1, None, None), None, None, "u") is True


@pytest.mark.parametrize("answer", [1, True, ["u"], {"owner": "u"}])
def test_a_tree_owner_that_is_not_an_account_id_refuses(monkeypatch, answer):
    monkeypatch.setattr(team_log, "core_rule", lambda op, **a: answer)

    with pytest.raises(ValueError):
        asyncio.run(personal_tree.tree_owner(None, None, {}))
