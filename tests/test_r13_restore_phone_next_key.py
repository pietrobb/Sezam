"""R13 int10-e2 (merge review B, B2): the phone and a key made after its full resync.

Carol is removed (K1 to K2), the phone syncs, the server is restored from
before the removal and the phone does the full resync it asks for. The log
refuses the server's copies (version 1 under K1), so the phone keeps its own
(version 2 under K2). Then an admin's device makes K3 over the lost K2, and
its copies are version 2 as well.

On 1fedb22 the phone took them for a second content of the version it held: it
dropped them, showed no item of the folder any more and warned that the honest
server is not to be trusted. Nothing in the app ended it. What a full resync
kept gives way now to any copy the log accepts, as on the page (restore-2).
"""

from __future__ import annotations

import copy

import pytest

from tests.phone_device import PhoneDevice
from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _sync
from tests.test_r13_phone_member_shared_folder import _phone_app
from tests.test_r13_restore_lost_key import _comes, story  # noqa: F401  (fixture)
from tests.test_r13_restore_requeued_rekey import _key, _on_server, _pw, _reads, _restored
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)

ALL = {"x": "v1", "c": "of Carol", "y": "of Dave"}


def _do(phone: PhoneDevice, command: str, **args) -> dict[str, str]:
    """{item name: password} the phone shows after it."""
    result = phone.do(command, **args)
    assert result["error"] is None, result["error"]
    return {e["name"]: e["value"] for e in result["view"]["entries"]}


def _told(phone: PhoneDevice) -> bool:
    return "EQUIVOCATION" in phone.log_path.read_text(encoding="utf-8")


@pytest.fixture
def after_the_resync(story, request):  # noqa: F811
    """The phone did its full resync; the folder's key is still lost."""
    team, user = story.team, getattr(request, "param", "admin")
    _sync(team.laptop, team.url)
    phone = _phone_app(team.url, team.tmp_path)
    try:
        _do(phone, "connect", username=user, password=PASSWORD)
        assert ALL.items() <= _do(phone, "sync").items()
        backup = copy.deepcopy(team.db._storage)
        story.admin.remove("carol")
        story.lost_key = _key(team)
        assert ALL.items() <= _do(phone, "sync").items()
        story.mine = phone.do("create_entry", parent=team.folder, name="mine", value="mine")
        assert story.mine["error"] is None
        assert (ALL | {"mine": "mine"}).items() <= _do(phone, "sync").items()
        _restored(team, backup)
        _do(phone, "unlock", username=user, password=PASSWORD)
        assert ALL.items() <= _do(phone, "full_resync").items()
        assert _key(team) == story.lost_key and not _on_server(team, story.lost_key)
        story.phone = phone
        yield story
    finally:
        phone.close()


@pytest.mark.parametrize("after_the_resync", ["admin", "dave"], indirect=True)
@pytest.mark.parametrize("maker", ["laptop", "page", "new page"])
def test_the_phone_shows_the_folder_after_the_next_key(after_the_resync, maker):
    """(What Carol wrote waits for an admin's device that had it: a new page did not.)"""
    story = after_the_resync
    _comes(story, maker)
    assert _key(story.team) != story.lost_key and _on_server(story.team, _key(story.team))
    shown = _do(story.phone, "sync")
    assert {"x": "v1", "y": "of Dave"}.items() <= shown.items()
    if maker == "new page":
        _comes(story, "laptop")
    for _ in range(2):
        assert ALL.items() <= _do(story.phone, "sync").items()
    assert not _told(story.phone)


def test_what_the_phone_puts_back_before_the_next_key_is_not_lost(after_the_resync):
    """With B1: the phone's item is on the server under the lost key when the
    laptop makes the next one."""
    story, team = after_the_resync, after_the_resync.team
    story.phone.do("import_unsent")  # (its "error" names the keys it leaves out)
    _do(story.phone, "sync", keep="mine")
    _comes(story, "laptop")
    assert _on_server(team, _key(team)) and _key(team) != story.lost_key
    assert ALL.items() <= _do(story.phone, "sync").items()
    story.phone.do("import_unsent")
    _do(story.phone, "sync", keep="mine")
    shown = _do(story.phone, "sync")
    assert (ALL | {"mine": "mine"}).items() <= shown.items()
    _sync(team.laptop, team.url)
    names = {e["name"]: e["id"] for e in team.laptop.list_entries(team.folder)}
    assert _reads(team.laptop, names["mine"]) == "mine"
    assert not _told(story.phone)


def test_a_server_that_equivocates_afterwards_is_still_reported(after_the_resync):
    """The copy held is the server's own again: two contents of one version."""
    story, team = after_the_resync, after_the_resync.team
    _comes(story, "laptop")
    _comes(story, "second")
    assert ALL.items() <= _do(story.phone, "sync").items()
    before = copy.deepcopy(team.db._storage)
    team.second.update_entry(team.x, fields=_pw("one"))
    _sync(team.second, team.url)
    other = next(copy.deepcopy(o) for o in team.db._storage["vault_objects"] if o["id"] == team.x)
    _restored(team, before)
    team.laptop.update_entry(team.x, fields=_pw("two"))
    _sync(team.laptop, team.url)
    assert _do(story.phone, "sync")["x"] == "two"
    # The next change it serves is the other content of that version.
    filler = team.laptop.create_entry(team.folder, "filler", _pw("filler"))
    _sync(team.laptop, team.url)
    rows = team.db._storage["vault_objects"]
    seq = next(o["commit_seq"] for o in rows if o["id"] == filler)
    rows[:] = [o for o in rows if o["id"] not in (team.x, filler)] + [{**other, "commit_seq": seq}]
    assert _do(story.phone, "sync")["x"] == "two"
    assert _told(story.phone)
