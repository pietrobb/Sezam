"""R13 b3 (int10-e review 2, B3): what the phone sent before the folder's next key.

Carol is removed (K1 to K2), the server is restored from before that and the
phone does the full resync it asks for. What the user then writes in the folder
goes out under K2, which the phone holds and the server does not. The laptop
makes K3 without K2 and leaves those items on it (int10-e2, B1). On 4f5cd84
nobody sealed them again: the item was gone from the phone after its next sync
and from every other device, and nothing said so. The desktop (may_reseal,
"mine") and the page (resealOwnWritesUnderSuccessors) seal what their account
sent again; the phone does now (VaultService._resealOwnSent).

The rule's guards, one by one: mobile/test/r13_phone_own_writes_rekey_test.dart.
"""

from __future__ import annotations

import base64
import copy

import pytest

from sezam.vault import revocation
from tests.phone_device import PhoneDevice
from tests.test_cross_client_password_change import _phone as flutter_test
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _sync
from tests.test_r13_phone_member_shared_folder import _phone_app
from tests.test_r13_restore_lost_key import _comes, story  # noqa: F401  (fixture)
from tests.test_r13_restore_requeued_rekey import _grant, _key, _on_server, _pw, _reads, _restored, _revoke
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)


def _row(team, object_id) -> dict:
    return next(o for o in team.db._storage["vault_objects"] if o["id"] == object_id)


def _sealed_with(team, object_id) -> str:
    row = _row(team, object_id)
    payload = row["payload"]
    payload = base64.b64decode(payload) if isinstance(payload, str) else bytes(payload)
    start = 4 if row["object_type"] == "entry" else 0
    return payload[start + 3:start + 29].decode()


def _versions(team, ids) -> dict:
    return {i: _row(team, i)["version"] for i in ids}


class Phone:
    def __init__(self, team, device: PhoneDevice, user: str):
        self.team, self.device, self.user = team, device, user

    def do(self, command, **args) -> dict[str, str]:
        """{item name: password} shown after it; it raised nothing and nothing
        is left for the user to decide."""
        result = self.device.do(command, **args)
        assert result["error"] is None, result["error"]
        assert result["view"]["conflicts"] == result["resolved"] == []
        self.dirty = set(result["view"]["dirty"])
        self.ids = {o["name"]: o["id"] for kind in ("nodes", "entries") for o in result["view"][kind]}
        return {e["name"]: e["value"] for e in result["view"]["entries"]}

    def write(self, name, parent) -> str:
        self.do("create_entry", parent=parent, name=name, value=name)
        return self.ids[name]

    def told(self) -> bool:
        return "EQUIVOCATION" in self.device.log_path.read_text(encoding="utf-8")


@pytest.fixture
def phone(story, request):  # noqa: F811
    """The phone of ``request.param`` (default Dave), synced."""
    team, user = story.team, getattr(request, "param", "dave")
    _sync(team.laptop, team.url)
    device = _phone_app(team.url, team.tmp_path)
    try:
        phone = Phone(team, device, user)
        phone.do("connect", username=user, password=PASSWORD)
        assert phone.do("sync").items() >= {"x": "v1", "c": "of Carol", "y": "of Dave"}.items()
        yield phone
    finally:
        device.close()


def _until_the_resync(story, phone, *others) -> None:  # noqa: F811
    """Carol removed on the page, the restore, the phone's full resync."""
    team = story.team
    backup = copy.deepcopy(team.db._storage)
    story.admin.remove("carol")
    story.lost_key = _key(team)
    phone.do("sync")
    for other in others:
        other.go()
    _restored(team, backup)
    phone.do("unlock", username=phone.user, password=PASSWORD)
    phone.do("full_resync")
    assert _key(team) == story.lost_key and not _on_server(team, story.lost_key)


def _next_key(story, maker="laptop") -> str:  # noqa: F811
    _comes(story, maker)
    key = _key(story.team)
    assert key != story.lost_key and _on_server(story.team, key)
    return key


def test_what_the_phone_seals_again(tmp_path):
    flutter_test("http://127.0.0.1:9", tmp_path, {}, {}, "test/r13_phone_own_writes_rekey_test.dart")


@pytest.mark.parametrize("phone", ["admin", "dave"], indirect=True)
@pytest.mark.parametrize("maker, then", [("laptop", "sync"), ("page", "full_resync")])
def test_what_the_phone_sent_before_the_next_key_is_not_lost(story, phone, maker, then):  # noqa: F811
    team = story.team
    _until_the_resync(story, phone)
    own = {"admin": ("x", team.x), "dave": ("y", team.y)}[phone.user]
    fresh = phone.write("fresh", team.folder)
    gone = phone.write("gone", team.folder)
    phone.do("create_folder", parent=team.folder, name="Sub")
    sub = phone.ids["Sub"]
    deep = phone.write("deep", sub)
    phone.do("sync")
    phone.do("delete_entry", id=gone)
    phone.do("edit_entry", id=own[1], name=own[0], value="edited")
    phone.device.do("sync", keep="mine")  # over the server's copy from before the re-key
    phone.do("sync")
    sent = (fresh, sub, deep, own[1])
    assert {_sealed_with(team, i) for i in (*sent, gone)} == {story.lost_key}
    before = _versions(team, (*sent, gone))

    key = _next_key(story, maker)
    want = {"fresh": "fresh", "deep": "deep", own[0]: "edited"}
    assert phone.do(then).items() >= want.items()
    assert phone.do("sync").items() >= want.items()
    assert not phone.dirty and not phone.told()
    assert {_sealed_with(team, i) for i in sent} == {key}
    after = _versions(team, (*sent, gone))
    assert after == {**{i: before[i] + 1 for i in sent}, gone: before[gone]}

    # Every other device has them, and nobody writes them again.
    for name in ("laptop", "dave", "second"):
        _comes(story, name)
    for vault in (team.laptop, team.vaults["dave"], team.second):
        assert (_reads(vault, fresh), _reads(vault, deep), _reads(vault, own[1])) == ("fresh", "deep", "edited")
    assert story.admin.go().items() >= want.items()
    for command in ("sync", "full_resync", "sync", "sync"):
        shown = phone.do(command)
        assert shown.items() >= want.items() and "gone" not in shown
    _sync(team.laptop, team.url)
    assert _versions(team, (*sent, gone)) == after and not phone.told()


@pytest.mark.parametrize("then", ["sync", "pull"])
def test_the_page_of_the_account_was_faster(story, phone, then):  # noqa: F811
    """Dave's page holds K2 too and seals the same items while the phone's
    seals wait to be sent. It changed one and deleted another meanwhile. The
    phone changed nothing but the key: no conflict to ask about."""
    team = story.team
    page = story.page("dave-page", "dave")
    _until_the_resync(story, phone, page)
    page.go()
    same, edited, deleted = (phone.write(name, team.folder) for name in ("same", "edited", "deleted"))
    phone.do("sync")
    page.step("save_object", mode="entry", parent="ROOT", name="moved", confirm=True,
              fields=[{"key": "password", "value": "moved"}])
    moved = next(e["id"] for e in page.step("refresh")["view"]["entries"] if e["name"] == "moved")
    page.step("save_object", mode="entry", id=moved, parent=team.folder)
    phone.do("sync")
    ids = (same, edited, deleted, moved)
    assert {_sealed_with(team, i) for i in ids} == {story.lost_key}

    key = _next_key(story)
    want = {"same": "same", "edited": "edited", "moved": "moved", "deleted": "deleted"}
    assert phone.do("pull").items() >= want.items()
    assert phone.dirty == set(ids)
    page.go()
    page.step("save_object", mode="entry", id=edited, name="edited", fields=[{"key": "password", "value": "newer"}])
    page.step("delete_entry", id=deleted)
    versions = _versions(team, ids)

    # Refused, and the pull that ends this push fails: no word of it, the user changed nothing.
    phone.do("push", fault={"refuse": {"path": "/api/sync", "method": "GET", "status": 503}})
    assert phone.dirty == set(ids) and _versions(team, ids) == versions
    shown = phone.do(then)
    del want["deleted"]
    want["edited"] = "newer"
    for _ in range(2):
        assert shown.items() >= want.items() and "deleted" not in shown
        assert not phone.dirty and not phone.told()
        assert page.go().items() >= want.items()
        shown = phone.do("sync")
    assert _versions(team, ids) == versions
    assert {_sealed_with(team, i) for i in (same, edited, moved)} == {key}
    _sync(team.laptop, team.url)
    assert _reads(team.laptop, moved) == "moved" and _reads(team.laptop, edited) == "newer"


@pytest.mark.parametrize("phone", ["admin", "dave"], indirect=True)
@pytest.mark.parametrize("first", ["laptop", "phone"])
def test_the_laptop_seals_it_too(story, phone, first, monkeypatch):  # noqa: F811
    """No restore: the phone's item reaches the server between the laptop's
    pull and its re-key. The laptop (the folder's owner) and the phone (the
    writer) both seal it again; whoever sends second gives way."""
    team, late = story.team, []
    send = revocation._send_removal

    def removal(*args, **kwargs):
        late.append(phone.write("late", team.folder))
        phone.do("sync")
        return send(*args, **kwargs)
    monkeypatch.setattr(revocation, "_send_removal", removal)
    old = _key(team)
    _revoke(team, team.laptop, "carol")
    [item] = late
    assert _sealed_with(team, item) == old != _key(team)

    phone.do("pull")
    assert phone.dirty == {item}
    if first == "laptop":
        _sync(team.laptop, team.url)
        team.laptop.update_entry(item, fields=_pw("newer"))
        _sync(team.laptop, team.url)
    else:
        _client(team.laptop, team.url).pull()  # its own seal is queued
        phone.do("sync")
        _sync(team.laptop, team.url)
        assert not team.laptop.db.fetchall("SELECT 1 FROM sync_conflicts")
    versions = _versions(team, [item])
    for _ in range(2):
        assert phone.do("sync")["late"] == ("newer" if first == "laptop" else "late")
        assert not phone.dirty and not phone.told()
        _sync(team.laptop, team.url)
    assert _versions(team, [item]) == versions
    assert _sealed_with(team, item) == _key(team)


def test_lowered_to_read_it_sends_nothing_and_drops_nothing(story, phone):  # noqa: F811
    team = story.team
    _until_the_resync(story, phone)
    fresh = phone.write("fresh", team.folder)
    phone.do("sync")
    _next_key(story)
    _grant(team, team.laptop, "dave", team.folder, "read")
    _sync(team.laptop, team.url)
    for _ in range(2):
        phone.do("sync")
        assert not phone.dirty
    assert _versions(team, [fresh]) == {fresh: 1} and _sealed_with(team, fresh) == story.lost_key

    _grant(team, team.laptop, "dave", team.folder, "write")
    _sync(team.laptop, team.url)
    for _ in range(2):
        assert phone.do("sync")["fresh"] == "fresh"
    assert _versions(team, [fresh]) == {fresh: 2} and _sealed_with(team, fresh) == _key(team)
    _sync(team.laptop, team.url)
    assert _reads(team.laptop, fresh) == "fresh"


@pytest.mark.parametrize("phone", ["admin"], indirect=True)
@pytest.mark.parametrize("then", ["sync", "full_resync"])
def test_sealed_but_not_sent_when_the_key_changes_again(story, phone, then):  # noqa: F811
    """The app ends between the seal and the push, and K4 comes: the item goes
    out once, under K4."""
    team = story.team
    _until_the_resync(story, phone)
    fresh = phone.write("fresh", team.folder)
    phone.do("sync")
    third = _next_key(story)
    phone.do("pull")
    assert phone.dirty == {fresh}
    _comes(story, "dave")
    _revoke(team, team.laptop, "dave")
    assert _key(team) != third and _sealed_with(team, fresh) == story.lost_key
    phone.device.do("lock")
    phone.do("unlock", username="admin", password=PASSWORD)
    for command in (then, "sync", "sync"):
        assert phone.do(command)["fresh"] == "fresh"
    assert not phone.dirty and not phone.told()
    assert _versions(team, [fresh]) == {fresh: 2} and _sealed_with(team, fresh) == _key(team)
    _sync(team.laptop, team.url)
    assert _reads(team.laptop, fresh) == "fresh"
