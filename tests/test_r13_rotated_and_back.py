"""R13 I7: a member only a log that lost their removal lets back in gets no key
by rotating their identity (int10-c review 1 N2, D4 (2)).

The admin removed Carol; the server lost its log and the admin's second device
put its shorter copy back, with Carol in it. Rule P stops the next re-key there
(tests/test_r13_rekey_net.py) unless an envelope of this account to her is
newer than that removal. Her new identity brought one: an admin device seals
the current key again to a member who rotated. The re-key then gave her the
next key too, and she read what was written after it. The admin's own rotation
sealed one to her as well.

The same question is asked before those envelopes are sealed. A member really
let in again has such an envelope from the grant, and still gets the keys.

Since ROOT_CAUSE_PLAN step 3.1 her own device seals to her new identity what she
opened before (SPEC Q8), here the key from before her removal. That gives her
nothing she did not have, and it is no word of the admin: rule P stops the next
re-key as before.
"""

from __future__ import annotations

import pytest

from sezam import teamlog
from sezam.vault import revocation
from tests import lost_grant as lg
from tests.test_integration_client_server import _client, server  # noqa: F401
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_grant_key import _envelopes, _resync, _team
from tests.test_r13_removal_unnamed import NODE, Page, _reads
from tests.test_r13_rotation_meets_a_key_the_log_lost import _lose_the_log, _rotate

BY = pytest.mark.parametrize("by", ["desktop", pytest.param("page", marks=NODE)])


class _Admin:
    """The admin's device that knows only the log from before the removal."""

    def __init__(self, run, by):
        self.run, self.page = run, Page(run) if by == "page" else None
        if self.page:
            self.page.open()

    def pull(self) -> None:
        for _ in range(2):
            self.page.pull() if self.page else _sync(self.run.short, self.run.url)

    def remove(self, name) -> str:
        """Why the member was not removed, or ""."""
        if self.page:
            said = str(self.page.tab.do("revoke", user_id=self.run.ids[name])["error"] or "")
            return "" if said.startswith("admin.rekey_legacy_kept") else said
        try:
            revocation.revoke_member(self.run.short, _client(self.run.short, self.run.url), self.run.ids[name])
        except revocation.RekeyPending as exc:
            return str(exc)
        return ""

    def close(self) -> None:
        if self.page:
            self.page.close()


@pytest.fixture
def story(server, tmp_path, monkeypatch):  # noqa: F811
    """``story(by, changes)``: Dave was lowered to read, then the laptop
    removed Carol; the log lost both, and what ``changes`` did after them.
    (Without the lowering the lost removal is put back: lost_rekey_record.)"""
    opened = []

    def play(by, changes=lambda run: None):
        run = _team(server, tmp_path, monkeypatch, "write")
        run.k1 = teamlog.current_key(_state(run.db), run.folder)
        run.admin = _Admin(run, by)
        opened.append(run.admin)
        lg._give(run, "dave", run.folder, "read")
        _sync(run.laptop, run.url)
        run.carol = _client(run.laptop, run.url).team_state().members[run.ids["carol"]]
        revocation.revoke_member(run.laptop, _client(run.laptop, run.url), run.ids["carol"])
        _sync(run.laptop, run.url)
        changes(run)
        _lose_the_log(run.db)
        run.admin.pull()
        log = _state(run.db)
        assert log.members[run.ids["carol"]].active and teamlog.current_key(log, run.folder) == run.k1
        return run

    yield play
    for admin in opened:
        admin.close()


def _let_in_again(run) -> None:
    _client(run.laptop, run.url).append_team_log([("member.add", {
        "user_id": run.ids["carol"], "signing_pk": run.carol.signing_pk, "encryption_pk": run.carol.encryption_pk,
        "role": "member"})])
    lg._give(run, "carol", run.folder, "write")
    _sync(run.laptop, run.url)  # no other device sees it: one that did would put the longer log back


def _and_two_re_keys_since(run) -> None:
    """Her envelope from the grant went with the first one: only the newest key has one."""
    _let_in_again(run)
    for name in ("dave", "bob"):
        lg._give(run, name, run.folder, "write")
        lg._give(run, name, run.folder, "read")
        _sync(run.laptop, run.url)


def _carol_rotates(run) -> None:
    carol = run.vaults["carol"]
    _sync(carol, run.url)
    _rotate(carol, _client(carol, run.url), run.url).push()
    _sync(carol, run.url)
    if run.admin.page:  # an open one takes no pull with her new signature: the admin signs in in another browser
        run.admin.close()
        run.admin.page.open()
    run.admin.pull()
    assert teamlog.current_key(_state(run.db), run.folder) == run.k1  # nobody put the longer log back


def _opens(run, name="carol") -> bool:
    """Whether a new device of the member opens the folder's current key."""
    run.new_devices = getattr(run, "new_devices", 0) + 1  # one that never saw the admin's former identity
    new = lg.fresh_device(run, f"{name}-new-{run.new_devices}", name)
    try:
        new.dek_mgr.unlock_dek(teamlog.current_key(_state(run.db), run.folder))
    except Exception:  # noqa: BLE001 - it does not
        return False
    return True


def _from_the_admin(run) -> list[str]:
    """The levels the admin sealed the current key to Carol with; not what her own device did."""
    hers, mine = run.ids["carol"], teamlog.current_key(_state(run.db), run.folder)
    return sorted(o["access_level"] for o in run.db._storage["vault_objects"]
                  if o["object_type"] == "envelope" and o["target_user_id"] == hers and o["parent_ref"] == mine
                  and not o["is_deleted"] and o["signature_user_id"] != hers)


def _bob_goes_only_after_carol(run) -> None:
    said = run.admin.remove("bob")
    assert run.ids["carol"] in said and ("again first" in said or "rekey_removed_is_back" in said), said
    assert run.admin.remove("carol") == ""
    if run.admin.page:  # it refused before it sent anything: the admin repeats it
        assert run.admin.remove("bob") == ""
    run.admin.pull()
    log = _state(run.db)
    assert not log.members[run.ids["carol"]].active and not log.members[run.ids["bob"]].active
    assert _envelopes(run, "carol") == _envelopes(run, "bob") == [] and _envelopes(run) == ["write"]


@BY
def test_a_removed_member_gets_no_key_for_a_new_identity(story, by):
    run = story(by)
    _carol_rotates(run)
    assert _from_the_admin(run) == [] and _envelopes(run, "carol") == ["write"]
    _bob_goes_only_after_carol(run)


def test_nor_when_the_server_hides_that_her_envelope_was_withdrawn(story):
    """The device still holds the one from before the removal: sealed to her
    former identity, it opens no more, and is not sealed again either."""
    def hide(run):
        objects = run.db._storage["vault_objects"]
        hidden = [o for o in objects if o["object_type"] == "envelope" and o["target_user_id"] == run.ids["carol"]]
        assert hidden and all(o["is_deleted"] for o in hidden)
        objects[:] = [o for o in objects if o not in hidden]

    run = story("desktop", hide)
    held = "SELECT id FROM access_envelopes WHERE user_id = ? AND dek_id = ?", (run.ids["carol"], run.k1)
    before = [row["id"] for row in run.short.db.fetchall(*held)]
    _carol_rotates(run)
    assert before and [row["id"] for row in run.short.db.fetchall(*held)] == before and _from_the_admin(run) == []
    _bob_goes_only_after_carol(run)


def test_nor_when_the_admin_rotates(story):
    """The full resync first: the server takes no rotation that leaves out what the lost re-key sealed."""
    run = story("desktop")
    _resync(run, run.short)
    _rotate(run.short, _client(run.short, run.url), run.url).push()
    run.admin.pull()
    assert _envelopes(run, "carol") == [] and _envelopes(run, "bob") == ["read"]
    _bob_goes_only_after_carol(run)


@BY
@pytest.mark.parametrize("changes", [_let_in_again, _and_two_re_keys_since], ids=["let in", "re-keyed twice since"])
def test_a_member_let_in_again_before_the_loss_gets_the_key(story, by, changes):
    run = story(by, changes)
    _carol_rotates(run)
    # The page still seals for a member who rotated on an older version.
    assert _from_the_admin(run) == (["write"] if by == "page" else [])
    assert set(_envelopes(run, "carol")) == {"write"} and _opens(run)
    assert run.admin.remove("bob") == ""
    run.admin.pull()
    assert _state(run.db).members[run.ids["carol"]].active and _opens(run)


@pytest.mark.parametrize("changes", [_let_in_again, _and_two_re_keys_since], ids=["let in", "re-keyed twice since"])
def test_and_keeps_it_when_the_admin_rotates(story, changes):
    """The rotation withdraws the envelope that proves it only after the question."""
    run = story("desktop", changes)
    _resync(run, run.short)
    for _ in range(2):  # the second one has only the first one's envelope to go by
        _rotate(run.short, _client(run.short, run.url), run.url).push()
        run.admin.pull()
        assert _envelopes(run, "carol") == ["write"] and _opens(run)
    assert run.admin.remove("bob") == ""
    run.admin.pull()
    assert _state(run.db).members[run.ids["carol"]].active and _opens(run)


@pytest.mark.parametrize("first", ["the grant", "the rotation"])
def test_so_does_one_the_admin_gives_the_folder_after_it(story, first, caplog):
    """The command the log line names, also for her new identity."""
    run = story("desktop")
    if first == "the rotation":
        _carol_rotates(run)
        assert f"sezam grant-access {run.ids['carol']} {run.folder} --write" in caplog.text
    revocation.grant_member(run.short, _client(run.short, run.url), run.ids["carol"], run.folder, "write",
                            confirm_fingerprint=lambda _fp: True)
    if first == "the grant":
        _carol_rotates(run)
    assert _opens(run)
    assert run.admin.remove("bob") == ""
    run.items["late"] = run.short.create_entry(run.folder, "late", lg.pw("late"))
    _sync(run.short, run.url)
    _sync(run.vaults["carol"], run.url)
    assert _reads(run.vaults["carol"], run.items["late"]) == "late"
