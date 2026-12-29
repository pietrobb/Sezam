"""The phone changes the password: on the server, or it did not happen.

docs/ROOT_CAUSE_PLAN.md step 3.1, SPEC sections 2 and 3; the phone's half of
tests/test_key_change_cut_everywhere.py. The unmodified app services
(tests/phone_device.py) are cut at every step of the change: a request that
does not leave, a reply that does not come, a refusal, the app killed before
each request, each reply and each Keychain write. Afterwards exactly one of
the two passwords opens this phone without the network, the server's one opens
it with the network, and everything opens on every program.
"""

from __future__ import annotations

import json
import os

import pytest

from sezam import cli
from sezam.crypto.aead import decrypt_account_keypair, encrypt_dek_wrap
from sezam.crypto.kdf import Argon2Params, derive_kek_and_proof
from sezam.models import new_ulid, ulid_to_bytes
from tests.key_changes import change_keys
from tests.phone_device import PhoneDevice, flutter
from tests.test_cross_client_password_change import _phone
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _entry_value,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_page_password_change import NEW, SECRETS, account  # noqa: F401  (fixture)

pytestmark = pytest.mark.skipif(
    flutter() is None and os.environ.get("SEZAM_REQUIRE_FLUTTER") != "1", reason="flutter is not installed")
CHANGE = "/api/sync"
OFFLINE = "You are offline. Nothing was changed; the current password stays."
DONE = {"unopened": 0, "print_shares": False}  # what the dialog tells


def shown(answer: dict) -> dict:
    return {e["name"]: e["value"] for e in answer["view"].get("entries", ())}


class Phone:
    """The admin's phone, signed in and in step with the server."""

    def __init__(self, account, username="admin"):  # noqa: F811
        self.account, self.username = account, username
        self.device = PhoneDevice(account.url, account.tmp_path / "phone")

    def __enter__(self):
        try:
            self.ok("connect", username=self.username, password=PASSWORD)
            self.ok("sync")
        except BaseException:
            self.device.close()
            raise
        return self

    def __exit__(self, *_exc):
        self.device.close()

    def do(self, action, **step) -> dict:
        answer = self.device.do(action, **step)
        assert not str(answer["error"]).startswith("threw:"), answer
        return answer

    def ok(self, action, **step) -> dict:
        answer = self.do(action, **step)
        assert answer["error"] is None, answer
        return answer

    def change(self, old=PASSWORD, new=NEW, **step) -> dict:
        return self.do("change_password", password=old, new_password=new, **step)

    def sign_in(self, password, previous=None) -> dict:
        self.ok("lock")
        self.ok("unlock", username=self.username, password=password, previous=previous)
        return self.ok("sync")

    def opens_without_network(self, password) -> bool:
        self.ok("lock")
        answer = self.do("unlock_offline", password=password)
        assert answer["error"] is not None or shown(answer) == SECRETS, answer
        return answer["error"] is None

    def only(self, password, other) -> None:
        """This phone: `password` signs in and opens everything, with and
        without the network, and `other` does not."""
        assert self.account.server_takes(password) and not self.account.server_takes(other)
        assert shown(self.sign_in(password, previous=other)) == SECRETS
        assert self.opens_without_network(password) and not self.opens_without_network(other)
        self.sign_in(password)


def test_a_changed_password_opens_every_program(account):  # noqa: F811
    """Changed in the phone's settings: the phone goes on, and the new
    password opens the desktop, a new desktop and the page; the old one none."""
    with Phone(account) as phone:
        result = phone.change()
        assert result["error"] is None and result["told"] == DONE, result
        assert account.epoch() == 1 and shown(result) == SECRETS
        servers = next(n["id"] for n in result["view"]["nodes"] if n["name"] == "Servers")
        phone.ok("create_entry", parent=servers, name="after", value="phone")
        assert phone.ok("sync")["view"]["dirty"] == []
        assert shown(phone.sign_in(NEW)) == {**SECRETS, "after": "phone"}
        assert phone.do("unlock_offline", password=PASSWORD)["error"]
    client = _client(account.desktop, account.url)
    with pytest.raises(RuntimeError, match="Wrong current account password"):
        client.adopt_rotated_key_material(account.desktop, PASSWORD)
    client.adopt_rotated_key_material(account.desktop, NEW)
    client.pull()
    fresh = _vault(account.tmp_path / "fresh", "admin")
    cli._server_connect_flow(account.url, fresh, NEW)
    for vault in (account.desktop, fresh):
        assert {e["name"] for n in vault.list_nodes() for e in vault.list_entries(n["id"])} >= {"db01", "after"}
    fresh.lock()
    page = account.tab(NEW, fresh=True).do("refresh")
    assert {e["name"]: e["password"] for e in page["view"]["entries"]} == {**SECRETS, "after": "phone"}


def test_refused_or_unanswered_changes_nothing(account):  # noqa: F811
    with Phone(account) as phone:
        for fault, said in [
            ({"down": [CHANGE]}, OFFLINE),  # nothing went out
            ({"down": ["/api/auth/challenge"]}, OFFLINE),
            ({"refuse": {"path": CHANGE, "method": "POST", "status": 403, "body": {"detail": "no"}}},
             "Not done: no. Nothing was changed."),
        ]:
            result = phone.change(fault=fault)
            assert result["error"] == said and result["told"] is None, result
            assert account.epoch() == 0 and result["view"]["unlocked"]
            assert shown(phone.ok("sync")) == SECRETS
        for old, new, said in [
            ("not-the-password-at-all", NEW, "Wrong current password"),
            (PASSWORD, PASSWORD, "Choose a new password"),
            (PASSWORD, "short", "at least"),
        ]:
            assert said in phone.change(old, new)["error"]
        phone.only(PASSWORD, NEW)


NO_SIGN_IN = {"fault": {"down": ["/api/auth/challenge"]}}  # the network comes back later
FINGER = "unlock_fingerprint"
WAYS = {  # to open this phone; the first is what the button of the lock screen does
    "password": ("unlock_offline", {}),
    "password, no network yet": ("unlock_offline", NO_SIGN_IN),
    "password the server is asked for": ("unlock", {"username": "admin"}),
    "fingerprint": (FINGER, {}),
    "fingerprint, no network yet": (FINGER, NO_SIGN_IN),
}


def opened(phone: Phone, way: str, password: str, closed_by: str = "lock") -> dict:
    action, step = WAYS[way]
    phone.ok(closed_by)
    return phone.ok(action, **step, **({} if action == FINGER else {"password": password}))


def test_the_password_changes_after_every_way_to_open_the_phone(account):  # noqa: F811
    """After a lock and an unlock the phone answered "Take over the password
    change made on another device first", and nobody had changed anything."""
    now, other, said = PASSWORD, NEW, {}
    with Phone(account) as phone:
        phone.ok("enable_fingerprint")
        for closed_by in ("lock", "restart"):
            for way in WAYS:
                assert shown(opened(phone, way, now, closed_by)) == SECRETS
                result = phone.change(now, other)
                said[closed_by, way] = result["error"]
                if result["error"] is None:
                    now, other = other, now
                    assert result["told"] == DONE and shown(result) == SECRETS
        assert {way: error for way, error in said.items() if error} == {}
        assert account.epoch() == len(said)
        opened(phone, "fingerprint, no network yet", now)
        offline = phone.change(now, other, fault={"down": ["/api/auth/challenge", CHANGE]})
        assert offline["error"] == OFFLINE and account.epoch() == len(said)
        phone.only(now, other)


def test_a_password_changed_elsewhere_stops_the_change_after_every_way(account):  # noqa: F811
    """Changed on the desktop while this phone was closed, or since it was
    opened: this phone sends nothing built on the old password, and says what
    to do next. That is done here, and works."""
    now, other, client = PASSWORD, NEW, _client(account.desktop, account.url)
    with Phone(account) as phone:
        phone.ok("enable_fingerprint")
        for way in ("open all the time", *WAYS):
            if way == "password the server is asked for":
                continue  # the server does not take the old password, so this way does not open the phone
            change_keys(account.desktop, now, other)
            if way in WAYS:
                assert shown(opened(phone, way, now)) == SECRETS
            result = phone.change(now, "Third-Password-2026!")
            assert "changed on another device" in result["error"] and "Sync now" in result["error"], (way, result)
            assert result["told"] is None and account.server_takes(other), way
            assert "changed on another device" in phone.do("sync")["error"]  # Sync asks for the password
            assert shown(phone.ok("adopt", password=other)) == SECRETS
            now, other = other, now
        client.pull()
        phone.only(now, other)


def test_another_password_at_the_same_number_stops_the_change(account):  # noqa: F811
    """A server put back from a backup took another change than this phone's:
    the same key epoch, another password. The server refuses, the phone says
    the way out, and it works."""
    with Phone(account) as phone:
        change_keys(account.desktop, PASSWORD, NEW)
        next(s for s in account.db._storage["sync_state"] if s["user_id"] == account.user_id)["key_epoch"] = 0
        opened(phone, "password", PASSWORD)
        result = phone.change(PASSWORD, "Third-Password-2026!")
        assert "another password" in result["error"] and "Lock Sezam" in result["error"], result
        assert account.server_takes(NEW) and account.epoch() == 0
        phone.only(NEW, PASSWORD)


def test_a_password_taken_over_is_not_asked_for_again(account):  # noqa: F811
    """The phone took the change over, and the network went before the pull.
    Opened again it has the keys the server has: Sync goes on, also with
    something to send, and does not ask for the password once more."""
    with Phone(account) as phone:
        change_keys(account.desktop, PASSWORD, NEW)
        assert "changed on another device" in phone.do("sync")["error"]
        phone.do("adopt", password=NEW, fault={"refuse": {"path": CHANGE, "method": "GET", "status": 503}})
        held = opened(phone, "password, no network yet", NEW)
        assert shown(held) == SECRETS
        phone.ok("create_personal", name="Made on the phone")
        opened(phone, "password", NEW)
        assert phone.ok("sync")["view"]["dirty"] == []
        assert phone.change(NEW, PASSWORD)["error"] is None
        phone.only(PASSWORD, NEW)


def test_an_answer_that_does_not_come_is_asked_for(account):  # noqa: F811
    """The server took it, its reply was lost, and once more its answer to
    'which password have you': the phone finds out and goes on under the new
    one. A request that got lost goes again."""
    with Phone(account) as phone:
        passwords = [PASSWORD, NEW, "Third-Password-2026!", "Fourth-Password-2026!"]
        for at, fault in enumerate([
            {"drop": CHANGE},
            {"drop": CHANGE, "refuse": {"path": "/api/meta", "status": 503}},
            {"refuse": {"path": CHANGE, "method": "POST", "status": 502}},
        ]):
            result = phone.change(passwords[at], passwords[at + 1], fault=fault)
            assert result["error"] is None and result["told"] == DONE, (fault, result)
            assert account.epoch() == at + 1
            phone.only(passwords[at + 1], passwords[at])


def test_no_answer_at_all_is_said_and_the_next_sync_asks(account):  # noqa: F811
    with Phone(account) as phone:
        result = phone.change(fault={"drop": CHANGE, "down": ["/api/meta"]})
        assert result["error"].startswith("Not confirmed, checking") and account.epoch() == 1, result
        assert shown(result) == SECRETS
        assert "changed on another device" in phone.do("sync")["error"]
        assert phone.opens_without_network(PASSWORD) and not phone.opens_without_network(NEW)
        assert shown(phone.ok("unlock_offline", password=PASSWORD)) == SECRETS
        assert phone.ok("adopt", password=NEW)["view"]["unlocked"]
        phone.only(NEW, PASSWORD)


def test_what_moved_on_meanwhile_is_taken_into_the_change(account):  # noqa: F811
    """A token that ran out, a key another device made in between: pull, build
    again. A password another device changed first refuses this one."""
    passwords = [PASSWORD, NEW, "Third-Password-2026!", "Fourth-Password-2026!", "Fifth-Password-2026!"]
    with Phone(account) as phone:
        for at, refusal in enumerate([
            {"status": 401}, {"status": 409, "body": {"detail": "one more", "code": "key_change_misses_deks"}},
            {"status": 409, "body": {"detail": "newer", "code": "atomic_batch_conflict"}},
        ]):
            result = phone.change(passwords[at], passwords[at + 1],
                                  fault={"refuse": {"path": CHANGE, "method": "POST", **refusal}})
            assert result["error"] is None and account.epoch() == at + 1, (refusal, result)
        now, client = passwords[3], _client(account.desktop, account.url)
        client.adopt_rotated_key_material(account.desktop, now)
        client.pull()
        folder = account.desktop.create_personal_folder("Made elsewhere")
        account.desktop.create_entry(folder, "newer", [{"key": "password", "value": "x", "sensitive": True}])
        client.push()
        result = phone.change(now, passwords[4])  # its own pull brings that folder's key
        assert result["error"] is None and shown(result) == {**SECRETS, "newer": "x"}, result
        client.adopt_rotated_key_material(account.desktop, passwords[4])
        change_keys(account.desktop, passwords[4], PASSWORD)
        late = phone.change(passwords[4], NEW)
        assert "changed on another device" in late["error"] and account.server_takes(PASSWORD), late
        assert shown(phone.ok("adopt", password=PASSWORD)) == {**SECRETS, "newer": "x"}


@pytest.mark.parametrize("at", ["request", "reply", "write"])
def test_the_app_killed_at_every_step(account, at):  # noqa: F811
    """Before each request, before each reply, before each Keychain write."""
    now, other, killed = PASSWORD, NEW, 0
    with Phone(account) as phone:
        while True:
            result = phone.change(now, other, fault={"kill": {"at": at, "n": killed + 1}})
            if result["error"] is None:
                break
            assert result["error"] == "killed" and not result["view"]["unlocked"], result
            killed += 1
            before, after = now, other
            opening = [p for p in (before, after) if phone.opens_without_network(p)]
            assert len(opening) == 1, (killed, opening)  # never none, never a mix
            taken = account.server_takes(after)
            assert taken != account.server_takes(before), killed
            assert taken or opening == [before], killed
            now, other = (after, before) if taken else (before, after)
            assert shown(phone.sign_in(now, previous=other)) == SECRETS
        assert killed >= {"request": 10, "reply": 10, "write": 5}[at], killed
        phone.only(other, now)
    fresh = _vault(account.tmp_path / "fresh", "admin")
    cli._server_connect_flow(account.url, fresh, other)
    assert {e["name"] for n in fresh.list_nodes() for e in fresh.list_entries(n["id"])} >= {"db01"}
    fresh.lock()


@pytest.mark.parametrize("path", ["/api/auth/challenge", "/api/org-recovery/status", CHANGE, "/api/auth/recover"])
def test_the_phone_locks_itself_during_the_change(account, path):  # noqa: F811
    """The lock wipes the vault's keys. The change went on with a wiped KEK:
    no own key opened, and the request named them all as left as they are."""
    with Phone(account) as phone:
        result = phone.change(fault={"lock_at": path})
        assert result["error"] and not result["view"]["unlocked"], result
        taken = account.server_takes(NEW)
        assert taken == ("is changed" in result["error"]) and taken != ("Nothing was changed" in result["error"]), result
        now, other = (NEW, PASSWORD) if taken else (PASSWORD, NEW)
        phone.only(now, other)
        account.only(now, other)  # every key the server has is under the password it takes


def test_a_key_no_password_opens_stops_nothing(account):  # noqa: F811
    """SPEC G4. An own key on the server that opens under no password kept a
    phone shut: it asked for the previous password for ever, and offline it
    opened nothing. Now it stays as it is, on this phone too, and is told."""
    dek_id = new_ulid()
    client = _client(account.desktop, account.url)
    client._request("POST", "/api/sync", {"key_epoch": 0, "objects": [client._make_sync_object(
        dek_id, "dek", encrypt_dek_wrap(
            dek_to_wrap=os.urandom(32), wrapping_key=os.urandom(32), wrapping_key_id=ulid_to_bytes(new_ulid()),
            dek_archive_id=ulid_to_bytes(dek_id), version=1))]}, auth=True)
    with Phone(account) as phone:
        phone.only(PASSWORD, NEW)
        result = phone.change()
        assert result["error"] is None and result["told"] == {**DONE, "unopened": 1}, result
        held = next(o for o in account.db._storage["vault_objects"] if o["id"] == dek_id)
        assert held["version"] == 1
        phone.only(NEW, PASSWORD)
        # Changed on another program, which leaves that key too: taken over here.
        client.adopt_rotated_key_material(account.desktop, NEW)
        client.pull()
        change_keys(account.desktop, NEW, PASSWORD)
        phone.only(PASSWORD, NEW)


def test_what_this_phone_could_not_send_does_not_stop_the_change(account):  # noqa: F811
    """Work done offline goes out first; an edit another device overtook stays
    here with its conflict. Both open under the new password."""
    with Phone(account) as phone:
        entry = next(e["id"] for e in phone.ok("view")["view"]["entries"] if e["name"] == "db01")
        offline = {"fault": {"down": ["/api/"]}}
        phone.do("create_personal", name="Made offline", **offline)
        phone.do("edit_entry", id=entry, name="db01", value="mine", **offline)
        client = _client(account.desktop, account.url)
        account.desktop.update_entry(entry, "db01", [{"key": "password", "value": "theirs", "sensitive": True}])
        assert client.push()["conflicts"] == []
        result = phone.change()
        assert result["error"] is None and len(result["view"]["dirty"]) == 1, result
        phone.ok("lock")
        held = phone.ok("unlock_offline", password=NEW)
        assert shown(held) == {**SECRETS, "db01": "mine"}
        assert "Made offline" in [n["name"] for n in held["view"]["nodes"]]
        phone.ok("lock")
        phone.ok("unlock", username="admin", password=NEW)
        phone.do("sync", keep="mine")  # the conflict dialog: keep mine
        assert phone.ok("sync")["view"]["dirty"] == []
    client.adopt_rotated_key_material(account.desktop, NEW)
    client.pull()
    assert _entry_value(account.desktop, "Servers", "db01", "password") == "mine"


def test_an_account_with_printed_shares_is_told_to_print_them_again(account):  # noqa: F811
    """The phone refused the change for the account that set the recovery up."""
    tab = account.tab()
    setup = tab.do("org_recovery_setup", threshold=2, total_shares=3, password=PASSWORD)
    assert setup["error"] is None, setup
    with Phone(account) as phone:
        result = phone.change()
        assert result["error"] is None and result["told"] == {**DONE, "print_shares": True}, result
        phone.only(NEW, PASSWORD)


def test_the_phone_opens_what_the_person_sealed_to_himself(server, tmp_path):  # noqa: F811
    """New keys made on the desktop: the envelopes of the team's folders are
    sealed by the person, not by an admin; the phone takes them over."""
    url, _db = server
    admin = _vault(tmp_path / "admin", "admin")
    ops = admin.create_node("Ops")
    admin.create_entry(ops, "vpn", [{"key": "password", "value": "ops-pw", "sensitive": True}])
    cli._server_connect_flow(url, admin, PASSWORD)
    member_id, member = _logged_member(url, tmp_path, admin, keep=True)
    _share_with_logged_member(url, admin, member_id, ops, "write")
    client = _client(member, url)
    client.pull()
    phone = PhoneDevice(url, tmp_path / "phone")
    try:
        def ok(action, **step):
            answer = phone.do(action, **step)
            assert answer["error"] is None, answer
            return answer

        ok("connect", username="member", password=PASSWORD)
        assert shown(ok("sync")) == {"vpn": "ops-pw"}
        client.change_password(member, PASSWORD, NEW, rotate_identity=True)
        assert "changed on another device" in phone.do("sync")["error"]
        ok("adopt", password=NEW)
        assert shown(ok("sync")) == {"vpn": "ops-pw"}
        ok("create_entry", parent=ops, name="note", value="mine")
        assert ok("sync")["view"]["dirty"] == []
        client.pull()
        assert {e["name"] for e in member.list_entries(ops)} == {"vpn", "note"}
        ok("change_password", password=NEW, new_password="Third-Password-2026!")
        assert shown(ok("sync")) == {"vpn": "ops-pw", "note": "mine"}
    finally:
        phone.close()
        for vault in (admin, member):
            vault.lock()


@pytest.mark.parametrize("program", ["phone", "page"])
def test_a_change_keeps_the_team_the_keys_name(account, program):  # noqa: F811
    """The account's keys name the team's founding (published with the
    desktop's change). A new password of any program keeps it, so a new device
    trusts the same team; the password from before the anchor is refused."""
    between = "Between-The-Two-2026!"
    client, admin = _client(account.desktop, account.url), account.desktop
    client.pull()
    if client.team_state() is None:
        client.found_team_log(new_ulid())
    genesis = client.team_state().genesis_hash

    def named(password):
        row = account.row()
        kek, _ = derive_kek_and_proof(password, bytes(row["argon2_salt"]),
                                      Argon2Params.from_dict(json.loads(row["argon2_params"])))
        return decrypt_account_keypair(bytes(row["encrypted_keypair"]), bytes(kek), account.user_id.encode())[1]

    assert named(PASSWORD) is None
    change_keys(admin, PASSWORD, between)
    assert named(between) == genesis
    if program == "phone":
        device = PhoneDevice(account.url, account.tmp_path / "phone")
        for action in ("connect", "sync"):
            answer = device.do(action, username="admin", password=between)
            assert answer["error"] is None, answer
    else:
        device = account.tab(between)
    try:
        back = device.do("change_password", password=between, new_password=PASSWORD)
        assert (back["error"] or back.get("alerts")) and account.epoch() == 1, back
        for epoch, (old, new) in enumerate([(between, NEW), (NEW, between)], start=2):
            changed = device.do("change_password", password=old, new_password=new)
            assert changed["error"] is None and account.epoch() == epoch, changed
            assert named(new) == genesis
    finally:
        if program == "phone":
            device.close()


def test_the_phones_rules_of_a_key_change(tmp_path):
    """(No server.) Which DEKs move and which stay as they are."""
    for name in ("key_rotation", "lockout_review"):
        _phone("http://127.0.0.1:9", tmp_path / name, {}, {}, f"test/{name}_test.dart")
