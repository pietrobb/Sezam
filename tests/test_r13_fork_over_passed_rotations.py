"""I20 (SecondAdminMachine, 300-example deep run on 9a7b17a): two of the
admin's desktops hold the team log with different identity rotations to the
same keys, and the server ends up with the one that names more of them.

The desktop rotates twice (K1 -> K2 -> K3) and the server takes it. The server
loses its team log. The laptop, behind both rotations, takes K3 over with the
password and puts the log back as it held it, with the one link it can sign,
K1 -> K3 (R15, SM21): the server takes that too. Then the server loses its
database and the desktop reseeds it, or it goes back to its backup: the log is
the desktop's again. On 9a7b17a (and on 4f5cd84, 4d25c41) the laptop refused it
for good, "its record N names keys this device does not hold": K2, retired one
record later. A page and a phone that had pulled the laptop's log did the same;
the desktop itself, if it had followed the laptop's log, refused its own two
rotations as withdrawn; Bob waited for "its author makes that change again".

The server is honest throughout. The rule on its own, for all three clients,
with what a server that lies gets: tests/test_r13_passed_rotations_rule.py.
"""

from __future__ import annotations

import copy
from types import SimpleNamespace

import pytest

from sezam import teamlog
from sezam.vault import revocation
from sezam.vault.reseed import rejoin_server, reseed_server
from sezam.vault.sync_client import KeyEpochStale, SyncClient
from sezam.vault.team_log_local import TeamLogMismatch
from tests.node_support import requires_node
from tests.phone_device import PhoneDevice, flutter
from tests.test_ai_r3_reseed import _wipe
from tests.test_integration_client_server import PASSWORD, server  # noqa: F401  (fixture)
from tests.test_r13_i9_reseed_leaves_a_folder_out import SHARED, _yes, story  # noqa: F401  (fixture)
from tests.test_r13_phone_sign_in_waits_for_the_log import _publish
from tests.test_r13_restore_lost_key import Page
from tests.test_review9_team_identity import _rotate
from tests.test_team_log_desktop import _forget_server_cache, team  # noqa: F401  (fixture)

LOSSES = ["the database, reseeded by the desktop", "all since the backup"]


def _rotations(records) -> list[str]:
    return [body["data"]["signing_pk"] for body in (teamlog.parse_body(r["body"]) for r in records)
            if body["type"] == "member.keys"]


def _copy_of(vault) -> list[dict]:
    return vault.db.fetchall("SELECT body FROM team_log ORDER BY seq")


def _served(story) -> list[dict]:  # noqa: F811
    return sorted(story.db._storage["team_log"], key=lambda row: row["seq"])


def _rotated_twice(story) -> None:  # noqa: F811
    """The laptop is behind; Bob has seen both."""
    story.sync(story.laptop)
    story.laptop_client = story.client(story.laptop)
    client = story.client(story.desktop)
    for _ in range(2):
        client = _rotate(story.desktop, client, story.url)
        assert client.push()["conflicts"] == []
    bob = story.client(story.bob)
    for change in bob.pull()["key_changes"]:  # he compares the new fingerprint, as after any rotation
        bob.confirm_tofu_key_change(change, story.desktop.keypair.fingerprint)
    story.sync(story.bob)
    story.backup = copy.deepcopy(story.db._storage)


def _the_laptop_puts_the_lost_log_back(story, current: str | None = None) -> None:  # noqa: F811
    story.db._storage["team_log"] = []
    story.db._storage["vault_team_log_copy"] = []  # else the server repairs itself
    _forget_server_cache()
    with pytest.raises(KeyEpochStale):
        story.laptop_client.pull()
    story.laptop_client.adopt_rotated_key_material(story.laptop, PASSWORD)
    story.sync(story.laptop)
    assert _rotations(_served(story)) == [current or story.desktop.keypair.signing_pk.hex()]
    assert _rotations(_copy_of(story.laptop)) == _rotations(_served(story))


def _the_desktops_log_is_back(story, loss: str) -> None:  # noqa: F811
    if loss == LOSSES[0]:
        _wipe(story.db)
        _forget_server_cache()
        reseed_server(story.desktop, story.url, PASSWORD)
        rejoin_server(story.bob, story.url, PASSWORD)
    else:
        story.server_is_restored_from_the_backup()
    assert len(_rotations(_served(story))) == 2


def _everybody_goes_on(story) -> None:  # noqa: F811
    """One log everywhere, and each can still write what the others read."""
    for vault, name in ((story.laptop, "by the laptop"), (story.desktop, "by the desktop"), (story.bob, "by Bob")):
        story.add(vault, story.folder, name)
        story.sync(story.laptop, story.desktop, story.bob)
    log = [row["body"] for row in _served(story)]
    for vault in (story.laptop, story.desktop, story.bob):
        assert [row["body"] for row in _copy_of(vault)] == log
        assert story.reads(vault, *story.items)
        assert story.client(vault).team_log_refusal() is None
    assert SHARED < story.on_server() == set(story.items)


@pytest.mark.parametrize("loss, met", [(LOSSES[0], "never"), (LOSSES[1], "never"), (LOSSES[1], "all")])
def test_every_desktop_follows_the_log_with_the_rotations_in_between(story, loss, met):  # noqa: F811
    """``met``: whether the desktop and Bob had followed the laptop's log. (A
    reseed then puts back the one log they all hold.)"""
    _rotated_twice(story)
    _the_laptop_puts_the_lost_log_back(story)
    if met == "all":
        story.sync(story.desktop, story.bob)
        assert len(_rotations(_copy_of(story.desktop))) == len(_rotations(_copy_of(story.bob))) == 1
    _the_desktops_log_is_back(story, loss)

    for vault in (story.laptop, story.desktop, story.bob):
        story.resync(vault)
    story.sync(story.laptop, story.desktop, story.bob)
    _everybody_goes_on(story)


def test_what_the_laptop_changed_on_its_own_log_is_made_again(story):  # noqa: F811
    """Nothing but the way to K3 is passed over: Bob's lower level, set on
    the laptop's log and lost with it, goes out again."""
    _rotated_twice(story)
    _the_laptop_puts_the_lost_log_back(story)
    revocation.grant_member(story.laptop, story.client(story.laptop), story.bob_id, story.folder, "read",
                            confirm_fingerprint=_yes)
    story.sync(story.laptop)
    _the_desktops_log_is_back(story, LOSSES[1])
    assert story.client(story.desktop).team_state().access[story.folder][story.bob_id] == "write"

    client = story.client(story.laptop)
    client._refresh_team_log()
    assert ["access.set", {"folder": story.folder, "user_id": story.bob_id, "level": "read"}] in [
        [kind, {k: v for k, v in data.items() if not k.startswith("_")}] for kind, data in client.pending_team_changes()]
    story.resync(story.laptop)
    story.sync(story.laptop)
    log = teamlog.replay([{"body": r["body"], "sig": r["sig"]} for r in _served(story)])
    assert log.access[story.folder][story.bob_id] == "read"


def test_a_rotation_not_sent_yet_does_not_stand_in_the_way(story):  # noqa: F811
    """The laptop rotates once more (K3 -> K4) and has not sent it: it holds
    K4, and both logs end on K3."""
    _rotated_twice(story)
    _the_laptop_puts_the_lost_log_back(story)
    _rotate(story.laptop, story.client(story.laptop), story.url)
    _the_desktops_log_is_back(story, LOSSES[1])

    story.client(story.laptop)._refresh_team_log()
    assert len(_rotations(_copy_of(story.laptop))) == 2
    story.resync(story.laptop)
    story.sync(story.laptop)
    assert _rotations(_served(story))[2:] == [story.laptop.keypair.signing_pk.hex()]


def test_nor_on_the_desktop_that_meets_the_one_link(story):  # noqa: F811
    _rotated_twice(story)
    third = story.desktop.keypair.signing_pk.hex()
    _rotate(story.desktop, story.client(story.desktop), story.url)  # K4, not sent
    _the_laptop_puts_the_lost_log_back(story, third)

    story.client(story.desktop)._refresh_team_log()
    assert _rotations(_copy_of(story.desktop)) == [third]
    story.sync(story.desktop)
    assert _rotations(_served(story)) == [third, story.desktop.keypair.signing_pk.hex()]


def _shown(names) -> None:
    assert SHARED <= set(names), names


@requires_node
@pytest.mark.parametrize("who", ["admin", "bob"])
def test_the_page_follows_either_log(story, who):  # noqa: F811
    """The admin's page has the laptop's log and meets the desktop's; Bob's
    has the desktop's and meets the laptop's."""
    def page():
        opened = Page(SimpleNamespace(url=story.url, tmp_path=story.tmp_path), "page", who)
        if who == "bob":
            opened.step("founder", open=True, fingerprint=story.desktop.keypair.fingerprint)
        _shown(opened.go())
        return opened
    _rotated_twice(story)
    early = page() if who == "bob" else None
    _the_laptop_puts_the_lost_log_back(story)
    opened = early or page()
    try:
        if who == "admin":
            _the_desktops_log_is_back(story, LOSSES[1])
        story.sync(story.desktop)
        story.add(story.desktop, story.folder, "after")
        assert opened.go()["after"] == "after"
        assert not [a for a in opened.alerts if "MISMATCH" in a], opened.alerts
    finally:
        opened.tab.close()


@pytest.mark.skipif(flutter() is None, reason="needs Flutter")
@pytest.mark.parametrize("loss", LOSSES)
def test_the_phone_follows_the_log_with_the_rotations_in_between(story, loss):  # noqa: F811
    _rotated_twice(story)
    _the_laptop_puts_the_lost_log_back(story)
    phone = PhoneDevice(story.url, story.tmp_path / "phone")
    try:
        assert phone.do("connect", username="admin", password=PASSWORD)["error"] is None
        assert phone.do("sync")["error"] is None
        _the_desktops_log_is_back(story, loss)
        if loss == LOSSES[0]:  # the reseeded server knows no session from before
            assert phone.do("unlock", username="admin", password=PASSWORD)["error"] is None
        done = phone.do("full_resync")
        assert done["error"] is None, done["error"]
        story.sync(story.desktop)
        story.add(story.desktop, story.folder, "after")
        done = phone.do("sync")
        assert done["error"] is None, done["error"]
        _shown(e["name"] for e in done["view"]["entries"])
        assert "after" in {e["name"] for e in done["view"]["entries"]}
    finally:
        phone.close()


# ── One rotation later: the server's log ends on keys the account has left since (review 1, B1) ──


def _comes_back(story, vault) -> None:  # noqa: F811
    """What the CLI leads the user through: a sync, the password where the
    server signs the account in with other keys, one full resync where told."""
    told = resynced = False
    for _ in range(6):
        try:
            if told and not resynced:
                story.resync(vault)
                resynced = True
            if not story.client(vault).pull().get("rollback_warning"):
                story.sync(vault)
                return
            told = True
        except (KeyEpochStale, TeamLogMismatch, RuntimeError) as exc:
            if isinstance(exc, KeyEpochStale) or "401" in str(exc):
                client = SyncClient(vault.db, story.url, vault.keypair, vault.db.get_meta("user_id"))
                client.set_dek_manager(vault.dek_mgr)
                client.adopt_rotated_key_material(vault, PASSWORD)
            elif "went back" in str(exc):
                told = True
            else:
                raise
        assert not (told and resynced), "told to resync again"
    raise AssertionError("the password and a full resync did not bring the device back")


def _bob_confirms(story, vault) -> None:  # noqa: F811
    client = story.client(story.bob)
    for change in client.pull()["key_changes"]:
        client.confirm_tofu_key_change(change, vault.keypair.fingerprint)
    story.sync(story.bob)


def _rotates(story, vault, times: int = 1) -> None:  # noqa: F811
    client = story.client(vault)
    for _ in range(times):
        client = _rotate(vault, client, story.url)
        assert client.push()["conflicts"] == []
    story.sync(vault)


@pytest.mark.parametrize("later", [1, 2])
@pytest.mark.parametrize("who", ["laptop", "desktop"])
def test_the_rotation_made_since_the_backup_is_linked_again(story, who, later):  # noqa: F811
    """Everybody followed K1 -> K3, a desktop went on to K4 (and K5); the
    backup ends on K3, which both desktops left. (On f5213f6: "names keys this
    device does not hold" and "one this device withdrew", for good.)"""
    _rotated_twice(story)
    _the_laptop_puts_the_lost_log_back(story)
    story.sync(story.desktop, story.bob)
    first = getattr(story, who)
    _rotates(story, first, later)
    second = story.desktop if who == "laptop" else story.laptop
    _comes_back(story, second)
    _bob_confirms(story, first)
    story.server_is_restored_from_the_backup()

    for vault in (first, second, story.bob):
        _comes_back(story, vault)
    assert _rotations(_served(story))[2:] == [first.keypair.signing_pk.hex()]
    _everybody_goes_on(story)


@pytest.mark.parametrize("later", [1, 2])
def test_and_when_the_desktop_behind_reseeds_the_server(story, later):  # noqa: F811
    _rotated_twice(story)
    _the_laptop_puts_the_lost_log_back(story)
    _rotates(story, story.laptop, later)
    _the_desktops_log_is_back(story, LOSSES[0])

    for vault in (story.laptop, story.desktop, story.bob):
        _comes_back(story, vault)
    _bob_confirms(story, story.laptop)
    assert _rotations(_served(story))[2:] == [story.laptop.keypair.signing_pk.hex()]
    _everybody_goes_on(story)


@pytest.mark.parametrize("times", [1, 2])
def test_the_rotations_the_backup_has_none_of(story, times):  # noqa: F811
    """No way in between on the server's side: the backup ends on K1, and the
    laptop, behind all of it, changes the team there before the desktop comes."""
    story.sync(story.laptop)
    story.backup = copy.deepcopy(story.db._storage)
    _rotates(story, story.desktop, times)
    _bob_confirms(story, story.desktop)
    story.server_is_restored_from_the_backup()
    _comes_back(story, story.laptop)
    revocation.grant_member(story.laptop, story.client(story.laptop), story.bob_id, story.folder, "read",
                            confirm_fingerprint=_yes)
    story.sync(story.laptop)

    for vault in (story.desktop, story.laptop):
        _comes_back(story, vault)
    assert _rotations(_served(story)) == [story.desktop.keypair.signing_pk.hex()]
    _comes_back(story, story.bob)


def test_a_member_follows_the_log_that_goes_on_from_the_keys_it_saw(story):  # noqa: F811
    """Bob saw K1 -> K2 -> K3 and meets K1 -> K3 -> K4."""
    _rotated_twice(story)
    _the_laptop_puts_the_lost_log_back(story)
    _rotates(story, story.laptop)
    _comes_back(story, story.desktop)

    _bob_confirms(story, story.laptop)
    _everybody_goes_on(story)


@requires_node
def test_a_members_page_too(story):  # noqa: F811
    _rotated_twice(story)
    opened = Page(SimpleNamespace(url=story.url, tmp_path=story.tmp_path), "page", "bob")
    try:
        opened.step("founder", open=True, fingerprint=story.desktop.keypair.fingerprint)
        _shown(opened.go())
        _the_laptop_puts_the_lost_log_back(story)
        _rotates(story, story.laptop)
        _comes_back(story, story.desktop)
        story.add(story.desktop, story.folder, "after")
        for step in ("accept_key_change", "login"):  # as after any rotation of the admin's
            opened.step(step, username="bob", password=PASSWORD, confirm=True)
        assert opened.go().get("after") == "after", opened.alerts
        assert not [a for a in opened.alerts if "MISMATCH" in a], opened.alerts
    finally:
        opened.tab.close()


@pytest.mark.skipif(flutter() is None, reason="needs Flutter")
def test_and_a_members_phone(story):  # noqa: F811
    _rotated_twice(story)
    _publish(story.bob, story.url, PASSWORD, "Bob's new password 7!")  # a new phone trusts the log by it
    phone = PhoneDevice(story.url, story.tmp_path / "phone")
    try:
        assert phone.do("connect", username="bob", password="Bob's new password 7!")["error"] is None
        done = phone.do("sync")
        assert done["error"] is None, done["error"]
        _shown(e["name"] for e in done["view"]["entries"])
        _the_laptop_puts_the_lost_log_back(story)
        _rotates(story, story.laptop)
        _comes_back(story, story.desktop)
        story.add(story.desktop, story.folder, "after")
        for step in ("accept_key_change", "sync"):
            done = phone.do(step)
            assert done["error"] is None, done["error"]
        assert "after" in {e["name"] for e in done["view"]["entries"]}
    finally:
        phone.close()
