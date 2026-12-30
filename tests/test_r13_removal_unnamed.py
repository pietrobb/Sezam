"""R13 lost grant, A: an admin removes a member the server's team log does not
name (the server lost, or cut, the end of its log). On 298a1b4:

* a desktop re-keyed nothing (own_to_removed asked for a member the log
  knows), so the removed member read every later secret; a server that cuts
  the log could cause it at will;
* a device with the longer log made its lost member.add and grant again and
  let them in; the next re-key then gave them its key, also after a removal
  from the page.

The removal is signed as an add and a removal in one append now, so every
device goes by the log (vault/unnamed_removal.py).

``lost_grant.set_up(grant="joined")``: Dave joined and got the folder in the
part the server lost; ``short`` never knew him.
"""

from __future__ import annotations

import shutil
from types import SimpleNamespace

import pytest

from sezam import key_vouchers, teamlog
from sezam.vault import pending_states, revocation
from sezam.vault.sync_client import SyncClient
from sezam.vault.sync_writers import LOG_REFUSED_ENVELOPES_META, UNKNOWN_KEY_ENVELOPES_META
from sezam.vault.team_migration import add_member, hand_over_admin
from tests import lost_grant as lg
from tests.node_support import node_problem
from tests.phone_device import PhoneDevice, flutter
from tests.restored_team import _join, _state, _sync
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_r13_d15_sa_web_lost_rekey import _removals
from tests.test_r13_rotation_meets_a_key_the_log_lost import _forget_server_cache, _lose_the_log
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.web_tab import WebTab

NODE = pytest.mark.skipif(node_problem() is not None, reason="node is needed for the page")
PHONE = pytest.mark.skipif(flutter() is None or shutil.which("cargo") is None, reason="flutter and cargo needed")
REMOVERS = [pytest.param("new tab", marks=NODE), "short desktop"]


def _set_up(server, tmp_path, monkeypatch, client="short desktop", **kw):  # noqa: F811
    return lg.set_up(server, tmp_path, monkeypatch, grant="joined",
                     page=None if client == "short desktop" else client, **kw)


def _the_server_says_nobody_was_revoked(run) -> None:
    for user in run.db._storage["users"]:
        if user["status"] == "revoked":
            user["status"] = "active"


def _the_server_restores_the_roles(run) -> None:
    """The copy it is restored from is older than the hand-over, too."""
    admin = run.laptop.db.get_meta("user_id")
    for user in run.db._storage["users"]:
        user["is_admin"] = 1 if user["id"] == admin else 0


def _secret(run, vault, name="secret") -> str:
    item = vault.create_entry(run.folder, name, lg.pw(name))
    _sync(vault, run.url)
    return item


def _reads(vault, item):
    try:
        return vault.get_field_value(item, "password")
    except Exception as exc:  # noqa: BLE001 - why not is not asked
        return type(exc).__name__


def _dave_reads(run, dave, item):
    """What Dave's device reads, whether the server still signs it in or not."""
    try:
        _sync(dave, run.url)
    except Exception as exc:  # noqa: BLE001 - refused: he reads what he holds
        print("not synced:", exc)
    return _reads(dave, item)


def _dave_opens(run, dave, name) -> bool:
    """Whether a key Dave ever opened seals the item on the server (he keeps them: D3)."""
    try:
        dave.dek_mgr.unlock_dek(lg.sealed_with(lg.row(run, name)))
    except Exception:  # noqa: BLE001 - he does not
        return False
    return True


def _dave_in_log(run):
    member = _state(run.db).members.get(run.ids["dave"])
    return None if member is None else member.active


def _nothing_waits(run, *vaults) -> None:
    for vault in vaults:
        client = _client(vault, run.url)
        assert client.pending_team_changes() == [] and client.set_aside_team_changes() == []


class Desktop:
    """The desktop of ``name``; the admin's is the laptop that made the lost changes."""

    def __init__(self, run, name="admin"):
        self.run, self.name = run, name

    def open(self):
        self.vault = self.run.laptop if self.name == "admin" else self.run.vaults[self.name]

    def pull(self) -> None:
        _sync(self.vault, self.run.url)
        _sync(self.vault, self.run.url)

    def close(self):
        pass


class Page(Desktop):
    """A tab, open since before the server lost its log."""

    def open(self):
        self.tab = WebTab(self.run.url, self.run.tmp_path / f"{self.name}.log")
        assert self.tab.do("login", username=self.name, password=PASSWORD)["error"] is None

    def pull(self) -> None:
        got = self.tab.do("refresh")
        if got["error"] or got["view"]["teamLogRefused"]:
            raise RuntimeError(f"{got['error']} {got['alerts']}")

    def close(self):
        self.tab.kill()


class Phone(Desktop):
    """A phone, connected before the server lost its log."""

    def open(self):
        self.phone = PhoneDevice(self.run.url, self.run.tmp_path / f"{self.name}-phone")
        assert self.phone.do("connect", username=self.name, password=PASSWORD)["error"] is None
        assert self.phone.do("pull")["error"] is None

    def pull(self) -> None:
        got = self.phone.do("pull")
        if "Token revoked" in (got["error"] or ""):  # the role changed: the user signs in again
            assert self.phone.do("unlock", username=self.name, password=PASSWORD)["error"] is None
            got = self.phone.do("pull")
        if got["error"]:
            raise RuntimeError(got["error"])

    def close(self):
        self.phone.close()


@pytest.fixture(params=[pytest.param(Desktop, id="laptop"), pytest.param(Page, id="page", marks=NODE),
                        pytest.param(Phone, id="phone", marks=PHONE)])
def holder(request):
    """A device that holds the longer log; ``holder(run, name)`` opens it."""
    opened = []

    def open_it(run, name="admin"):
        device = request.param(run, name)
        device.open()
        opened.append(device)
        run.holder = device

    yield open_it
    for device in opened:
        device.close()


# ── the removal itself ──────────────────────────────────────────────────


@pytest.mark.parametrize("client", REMOVERS)
def test_a_member_the_log_does_not_name_reads_nothing_after_the_removal(server, tmp_path, monkeypatch, client):  # noqa: F811
    run = _set_up(server, tmp_path, monkeypatch, client)
    dave = run.vaults["dave"]
    lg.remove(run, client, "dave")
    item = _secret(run, run.short)
    assert lg.sealed_with(lg.row(run, item)) != run.k1[run.folder]
    assert not _dave_opens(run, dave, item) and _dave_reads(run, dave, item) != "secret"
    assert not [o for o in run.db._storage["vault_objects"] if o["object_type"] == "envelope"
                and o["target_user_id"] == run.ids["dave"] and not o["is_deleted"]
                and o["parent_ref"] == run.k1[run.folder]]
    assert lg.reads(run.short, run)["made"] is None  # what Dave made waits as before: not this change's
    assert _dave_in_log(run) is False and _removals(run.db, run.ids["dave"]) == 1


def test_the_removal_is_made_when_its_second_pull_fails(server, tmp_path, monkeypatch):  # noqa: F811
    run = _set_up(server, tmp_path, monkeypatch)
    dave, real, pulls = run.vaults["dave"], SyncClient.pull, []

    def pull(self, *args, **kw):
        pulls.append(1)
        if len(pulls) == 2:
            raise RuntimeError("Network error: connection refused")
        return real(self, *args, **kw)

    monkeypatch.setattr(SyncClient, "pull", pull)
    revocation.revoke_member(run.short, _client(run.short, run.url), run.ids["dave"])
    monkeypatch.setattr(SyncClient, "pull", real)
    assert len(pulls) == 2
    _the_server_says_nobody_was_revoked(run)
    _sync(run.short, run.url)
    assert not _dave_opens(run, dave, _secret(run, run.short))


def test_a_grant_the_log_lost_is_kept_for_a_member_nobody_removed(server, tmp_path, monkeypatch):  # noqa: F811
    """Only the admin's own removal takes a member's envelope for a re-key:
    one the log does not name yet is waited for, as before. (Looked at before
    the pull that ends the push: any pull lets it go, its key is replaced now.)"""
    run = _set_up(server, tmp_path, monkeypatch)
    monkeypatch.setattr(SyncClient, "_closing_pull", lambda *_: False)
    revocation.revoke_member(run.short, _client(run.short, run.url), run.ids["carol"])
    waiting = run.short.db.get_meta_json(LOG_REFUSED_ENVELOPES_META) or {}
    assert run.ids["dave"] in {envelope["target_user_id"] for envelope in waiting.values()}


def _another_admin_lets_erik_in(tmp_path, monkeypatch):
    """The lost part handed the role to Carol, who let Erik in. Her hand-over
    re-keyed the folder: Erik holds only that lost key, and its archive opens
    the one the log put back names."""
    def before(run):
        carol = run.vaults["carol"]
        hand_over_admin(run.laptop, _client(run.laptop, run.url), run.ids["carol"], lambda _fp: True)
        _sync(carol, run.url)
        run.ids["erik"], run.vaults["erik"] = _join(run.url, _client(carol, run.url), tmp_path, monkeypatch, "erik")
        revocation.grant_member(carol, _client(carol, run.url), run.ids["erik"], run.folder, "read",
                                confirm_fingerprint=lambda _fp: True)
        _sync(run.vaults["erik"], run.url)
        _the_server_restores_the_roles(run)
    return before


@pytest.mark.parametrize("pulled", [True, False], ids=["grant pulled", "grant not pulled"])
def test_another_admins_lost_grant_goes_with_the_removal(server, tmp_path, monkeypatch, pulled):  # noqa: F811
    run = _set_up(server, tmp_path, monkeypatch, before_loss=_another_admin_lets_erik_in(tmp_path, monkeypatch))
    erik = run.vaults["erik"]
    assert _dave_opens(run, erik, _secret(run, run.short, "before"))
    if not pulled:
        run.short.db.set_meta_json(UNKNOWN_KEY_ENVELOPES_META, {})
    revocation.revoke_member(run.short, _client(run.short, run.url), run.ids["erik"])
    envelope = next(o for o in run.db._storage["vault_objects"] if o["target_user_id"] == run.ids["erik"]
                    and run.short.db.fetchone("SELECT 1 FROM deks WHERE id = ? AND node_id = ?",
                                              (o["parent_ref"], run.folder)))
    if not pulled:  # its envelope comes only now
        _give_again(run, envelope)
    _sync(run.short, run.url)
    _sync(run.short, run.url)
    item = _secret(run, run.short)
    assert not _dave_opens(run, erik, item)
    keys = len(_state(run.db).folders[run.folder])
    _give_again(run, envelope)
    _sync(run.short, run.url)
    _sync(run.short, run.url)
    assert len(_state(run.db).folders[run.folder]) == keys == 2  # one re-key, not one each time it comes


def _give_again(run, envelope) -> None:
    """The server hands an object out once more, as after it was written."""
    counter = run.db._storage["commit_counter"][0]
    envelope["commit_seq"], counter["next_seq"] = counter["next_seq"], counter["next_seq"] + 1


@pytest.mark.parametrize("pulled", [True, False], ids=["grant pulled", "grant not pulled"])
def test_another_admins_grant_on_the_folders_own_key_goes_too(server, tmp_path, monkeypatch, pulled):  # noqa: F811
    """Carol, admin in the lost part, had made Dave's grant: her signature is on his envelope."""
    def before(run):
        run.envelope = next(o for o in run.db._storage["vault_objects"] if o["target_user_id"] == run.ids["dave"]
                            and o["parent_ref"] == run.k1[run.folder] and not o["is_deleted"])
        message = key_vouchers.signed_message(run.envelope["id"], "envelope", run.envelope["parent_ref"],
                                              run.ids["dave"], 0, run.envelope["version"], run.envelope["payload_hash"])
        signature = run.vaults["carol"].keypair.to_nacl_signing_key().sign(message).signature
        run.envelope.update(signature_user_id=run.ids["carol"], client_signature=signature if isinstance(
            run.envelope["client_signature"], (bytes, bytearray)) else signature.hex())

    run = _set_up(server, tmp_path, monkeypatch, before_loss=before)
    dave = run.vaults["dave"]
    waiting = run.short.db.get_meta_json(LOG_REFUSED_ENVELOPES_META) or {}
    assert waiting[run.envelope["id"]]["signature_user_id"] == run.ids["carol"]
    if not pulled:
        run.short.db.set_meta_json(LOG_REFUSED_ENVELOPES_META, {})
    revocation.revoke_member(run.short, _client(run.short, run.url), run.ids["dave"])
    if not pulled:  # it comes only now
        _give_again(run, run.envelope)
    _sync(run.short, run.url)
    _sync(run.short, run.url)
    assert not _dave_opens(run, dave, _secret(run, run.short))


@NODE
def test_the_page_removes_another_admins_lost_grant(server, tmp_path, monkeypatch):  # noqa: F811
    run = _set_up(server, tmp_path, monkeypatch, "new tab",
                  before_loss=_another_admin_lets_erik_in(tmp_path, monkeypatch))
    erik = run.vaults["erik"]
    assert _dave_opens(run, erik, _secret(run, run.short, "before"))
    try:
        said = run.tabs[-1].do("revoke", user_id=run.ids["erik"])["error"]
        assert "rekey_legacy_kept" in said  # what Carol sealed with the lost key stays on it
    finally:
        lg.close_tabs(run)
    assert not _dave_opens(run, erik, _secret(run, run.short))


@NODE
def test_the_page_removes_a_member_whose_folder_it_cannot_rekey(server, tmp_path, monkeypatch):  # noqa: F811
    """The server keeps the folder's current key from the page: the removal is
    made (on 298a1b4 too), not refused for a re-key this page cannot build."""
    run = _set_up(server, tmp_path, monkeypatch, before_loss=_another_admin_lets_erik_in(tmp_path, monkeypatch))
    objects = run.db._storage["vault_objects"]  # only now: the desktop that put the log back sends the key again
    objects[:] = [o for o in objects if o["id"] != run.k1[run.folder]]
    lg.open_page(run, "new tab")
    try:
        said = run.tabs[-1].do("revoke", user_id=run.ids["erik"])["error"]
    finally:
        lg.close_tabs(run)
    assert "revocation_failed" not in (said or "")
    assert _state(run.db).members[run.ids["erik"]].active is False


# ── what can go wrong with it ───────────────────────────────────────────


def _the_network_fails(monkeypatch, name, *, sent: bool):
    real = getattr(SyncClient, name)

    def failing(self, *args, **kw):
        if sent:
            real(self, *args, **kw)
        raise RuntimeError("Network error: connection refused")

    monkeypatch.setattr(SyncClient, name, failing)
    return lambda: monkeypatch.setattr(SyncClient, name, real)


@pytest.mark.parametrize("sent", [False, True], ids=["not sent", "reply lost"])
def test_a_removal_the_network_cut_off_is_made_by_the_next_push(server, tmp_path, monkeypatch, sent):  # noqa: F811
    run = _set_up(server, tmp_path, monkeypatch)
    dave = run.vaults.pop("dave")
    restore = _the_network_fails(monkeypatch, "flush_team_log", sent=sent)
    with pytest.raises(revocation.RekeyPending, match="has NOT confirmed removal"):
        revocation.revoke_member(run.short, _client(run.short, run.url), run.ids["dave"])
    restore()
    if not sent:  # the laptop lets him in first: the queued removal still removes him
        _sync(run.laptop, run.url)
        assert _dave_in_log(run) is True
    assert lg.settle(run) == []
    assert _dave_in_log(run) is False and _removals(run.db, run.ids["dave"]) == 1
    assert not _dave_opens(run, dave, _secret(run, run.short))
    _nothing_waits(run, run.short, run.laptop)


def test_a_waiting_removal_is_not_refused_when_another_device_made_it(server, tmp_path, monkeypatch):  # noqa: F811
    run = _set_up(server, tmp_path, monkeypatch)
    run.vaults.pop("dave")
    restore = _the_network_fails(monkeypatch, "flush_team_log", sent=False)
    with pytest.raises(revocation.RekeyPending):
        revocation.revoke_member(run.short, _client(run.short, run.url), run.ids["dave"])
    restore()
    _sync(run.laptop, run.url)
    revocation.revoke_member(run.laptop, _client(run.laptop, run.url), run.ids["dave"])
    assert lg.settle(run) == []
    assert _dave_in_log(run) is False
    _nothing_waits(run, run.short)


def test_a_named_members_lost_grant_on_a_lost_key(server, tmp_path, monkeypatch):  # noqa: F811
    """The log names Dave, not his access to Ops: the lost part re-keyed Ops
    and gave him that key, whose archive opens the one the log names."""
    def before(run):
        carol = run.vaults["carol"]
        hand_over_admin(run.laptop, _client(run.laptop, run.url), run.ids["carol"], lambda _fp: True)
        _sync(carol, run.url)
        revocation.grant_member(carol, _client(carol, run.url), run.ids["dave"], run.ops, "read",
                                confirm_fingerprint=lambda _fp: True)
        _sync(run.vaults["dave"], run.url)
        _the_server_restores_the_roles(run)

    run = lg.set_up(server, tmp_path, monkeypatch, grant="raised", before_loss=before)
    dave, held = run.vaults["dave"], SimpleNamespace(**{**vars(run), "folder": run.ops})
    assert _dave_in_log(run) is True and run.ids["dave"] not in _state(run.db).access[run.ops]
    assert _dave_opens(run, dave, _secret(held, run.short, "before"))
    lg.remove(run, "short desktop", "dave")
    assert not _dave_opens(run, dave, _secret(held, run.short))


def test_a_rekey_that_waited_is_made_when_the_laptop_was_first(server, tmp_path, monkeypatch):  # noqa: F811
    run = _set_up(server, tmp_path, monkeypatch)
    dave = run.vaults.pop("dave")
    restore = _the_network_fails(monkeypatch, "push", sent=False)
    with pytest.raises(revocation.RekeyPending):
        revocation.revoke_member(run.short, _client(run.short, run.url), run.ids["dave"])
    restore()
    _sync(run.laptop, run.url)
    assert _dave_in_log(run) is False
    assert lg.settle(run) == []
    for vault, name in ((run.short, "one"), (run.laptop, "two")):
        assert not _dave_opens(run, dave, _secret(run, vault, name))


def _the_log_does_not_take_it(run, monkeypatch, why):
    from server.app import team_log

    if why == "an older server":  # it takes a member.add on the account's keys alone
        monkeypatch.setattr(team_log, "_removals_of_unnamed", lambda *_args, **_kw: set())
    else:  # the log's own rules: Carol holds one of these keys (she can take an encryption key nobody holds)
        carol = _state(run.db).members[run.ids["carol"]]
        monkeypatch.setattr(teamlog, "removal_keys", lambda _uid: {
            "signing_pk": "ab" * 32, "encryption_pk": carol.encryption_pk})


@pytest.mark.parametrize("why", ["an older server", "the log's rules"])
@pytest.mark.parametrize("named", [False, True], ids=["still unnamed", "named meanwhile"])
def test_a_removal_the_log_does_not_take_is_said_and_rekeyed(server, tmp_path, monkeypatch, named, why):  # noqa: F811
    """The account is revoked and re-keyed on this device, and the admin is
    told that another device may let them in again."""
    run = _set_up(server, tmp_path, monkeypatch)
    dave, dave_id = run.vaults.pop("dave"), run.ids["dave"]
    client = _client(run.short, run.url)
    with monkeypatch.context() as patched:
        _the_log_does_not_take_it(run, patched, why)
        with pytest.raises(revocation.RekeyPending, match="may let them in again: run 'sezam revoke-user"):
            revocation.revoke_member(run.short, client, dave_id)
        assert [i["change"][0] for i in client.set_aside_team_changes()] == ["member.add", "member.remove"]
        assert client.pending_team_changes() == [] and dave_id not in _state(run.db).members
        assert next(u for u in run.db._storage["users"] if u["id"] == dave_id)["status"] == "revoked"
        _sync(run.short, run.url)
        assert not _dave_opens(run, dave, _secret(run, run.short))
    if named:  # the laptop was first, as the message warns
        _sync(run.laptop, run.url)
        _sync(run.short, run.url)
        assert _dave_in_log(run) is True
    revocation.revoke_member(run.short, _client(run.short, run.url), dave_id)  # what the message says to do
    assert _dave_in_log(run) is False and lg.settle(run) == []
    assert _dave_in_log(run) is False
    _nothing_waits(run, run.short)  # done: it withholds nothing from a member let in again


# ── the pair's keys are nobody's (review 2) ─────────────────────────────


def _account(run, name) -> dict:
    return next(u for u in run.db._storage["users"] if u["id"] == run.ids[name])


def _the_server_keeps_half(run) -> None:
    """It cuts its log right after the removal's member.add."""
    log = sorted(run.db._storage["team_log"], key=lambda r: r["seq"])
    kinds = [teamlog.parse_body(r["body"])["type"] for r in log]
    last = max(i for i, kind in enumerate(kinds) if kind == "member.add")
    assert kinds[last + 1] == "member.remove"
    run.db._storage["team_log"] = log[:last + 1]
    _forget_server_cache()


@pytest.mark.parametrize("client", REMOVERS)
def test_half_of_the_removal_gives_nobody_a_key(server, tmp_path, monkeypatch, client):  # noqa: F811
    """Review 2 B1: the server put its own keys on Eve's account; the admin
    refused her fingerprint and revoked her. Kept without the member.remove,
    the signed member.add had those keys in the team, and a share made on the
    admin's other device asked for no fingerprint."""
    run = _set_up(server, tmp_path, monkeypatch, client)
    admin = _client(run.short, run.url)
    run.ids["eve"], run.vaults["eve"] = _join(run.url, admin, tmp_path, monkeypatch, "eve")
    other = lg.fresh_device(run, "other", "admin")
    lg.remove(run, client, "eve")
    _the_server_keeps_half(run)
    _account(run, "eve")["status"] = "active"
    eve = _state(run.db).members[run.ids["eve"]]
    assert eve.active and {"signing_pk": eve.signing_pk, "encryption_pk": eve.encryption_pk} == \
        teamlog.removal_keys(run.ids["eve"])
    assert bytes(_account(run, "eve")["encryption_pk"]).hex() != eve.encryption_pk
    asked = []
    for give in (lambda c: revocation.grant_member(other, c, run.ids["eve"], run.folder, "read",
                                                   confirm_fingerprint=lambda fp: asked.append(fp) or True),
                 lambda c: hand_over_admin(other, c, run.ids["eve"], lambda fp: asked.append(fp) or True)):
        with pytest.raises(ValueError, match="lacks the end of that removal: nothing is shared"):
            give(_client(other, run.url))
    assert asked == [] and run.ids["eve"] not in _state(run.db).access[run.folder]
    revocation.revoke_member(other, _client(other, run.url), run.ids["eve"])  # what the message says to do
    assert _state(run.db).members[run.ids["eve"]].active is False


@pytest.mark.parametrize("whose", ["made up", "Erik's"])
@pytest.mark.parametrize("client", REMOVERS)
def test_a_wrong_answer_about_the_keys_reaches_no_record(server, tmp_path, monkeypatch, client, whose):  # noqa: F811
    """Review 2 B2: the server answered with other keys for Dave while he was
    removed, and is honest since. They decided whose signature is right on
    every device that had not met Dave, and Erik, let in in the lost part too,
    was refused for good for his own keys (key_reused)."""
    def before(run):
        run.ids["erik"], run.vaults["erik"] = _join(run.url, _client(run.laptop, run.url), tmp_path, monkeypatch, "erik")
        lg._give(run, "erik", run.folder, "write")
        _sync(run.vaults["erik"], run.url)
        run.items["eriks"] = run.vaults["erik"].create_entry(run.folder, "eriks", lg.pw("eriks"))
        _sync(run.vaults["erik"], run.url)

    run = _set_up(server, tmp_path, monkeypatch, client, before_loss=before)
    real = {name: bytes(_account(run, "dave")[name]) for name in ("signing_pk", "encryption_pk")}
    _account(run, "dave").update({name: bytes(_account(run, "erik")[name]) if whose == "Erik's" else b"\x07" * 32
                                  for name in real})
    lg.remove(run, client, "dave")
    _account(run, "dave").update(real)
    assert lg.settle(run, order=("laptop", "erik", "short", "bob")) == []
    item = _secret(run, run.short, "later")
    assert lg.settle(run, order=("laptop", "erik", "short", "bob")) == []
    assert _dave_in_log(run) is False and _state(run.db).members[run.ids["erik"]].active
    assert _reads(run.vaults["bob"], item) == "later"
    if client == "short desktop":
        # Not after the page's, with an honest server neither: a grant made
        # again on the re-keyed folder brings Erik no key and his write waits.
        assert _reads(run.vaults["erik"], item) == "later" and _reads(run.short, run.items["eriks"]) == "eriks"
    new = lg.fresh_device(run, "bobs new one", "bob")
    assert _reads(new, item) == "later"
    pin = new.db.fetchone("SELECT signing_pk, encryption_pk FROM known_keys WHERE user_id = ?", (run.ids["dave"],))
    assert {name: bytes(pin[name]) for name in real} == real  # as before the removal: not the log's word
    assert _client(new, run.url)._log_member_key_ring(run.ids["dave"]) == ()


@pytest.mark.parametrize("says", ["pending", "no such account"])
@pytest.mark.parametrize("client", REMOVERS)
def test_an_account_that_holds_a_key_is_no_invitation(server, tmp_path, monkeypatch, client, says):  # noqa: F811
    """Review 2 B4: called one, the member was revoked on the server alone: no
    record, on the desktop no re-key, and the page reported success."""
    run = _set_up(server, tmp_path, monkeypatch, client)
    dave, account = run.vaults["dave"], _account(run, "dave")
    with monkeypatch.context() as patched:
        if says == "pending":
            account["status"] = "pending"
        else:  # the list the admin's device asks for names somebody else in his place
            from server.app.routers import users

            info = users.UserInfo
            patched.setattr(users, "UserInfo", lambda **row: info(**{
                **row, "id": "01JR00000000000000000000ZZ" if row["id"] == run.ids["dave"] else row["id"]}))
        lg.remove(run, client, "dave")
    assert _dave_in_log(run) is False and _removals(run.db, run.ids["dave"]) == 1
    assert not _dave_opens(run, dave, _secret(run, run.short, "one"))
    assert lg.settle(run) == []
    assert _dave_in_log(run) is False and not _dave_opens(run, dave, _secret(run, run.laptop, "two"))


@pytest.mark.parametrize("kept", ["with an unknown key", "stored"])
def test_wherever_the_device_keeps_their_envelope(server, tmp_path, monkeypatch, kept):  # noqa: F811
    run = _set_up(server, tmp_path, monkeypatch)
    db, dave_id = run.short.db, run.ids["dave"]
    held = db.get_meta_json(LOG_REFUSED_ENVELOPES_META)
    obj = next(o for o in held.values() if o["target_user_id"] == dave_id)
    db.set_meta_json(LOG_REFUSED_ENVELOPES_META, {i: o for i, o in held.items() if o is not obj})
    if kept == "stored":
        db.execute("INSERT INTO access_envelopes (id, dek_id, user_id, encrypted_dek, access_level, created_by) "
                   "VALUES (?, ?, ?, ?, 'read', ?)", (obj["id"], obj["parent_ref"], dave_id, b"x", run.ids["carol"]))
    else:
        db.set_meta_json(UNKNOWN_KEY_ENVELOPES_META, {obj["id"]: obj})
    _account(run, "dave")["status"] = "pending"
    monkeypatch.setattr(SyncClient, "pull", lambda _self, **_kw: None)  # none of it comes again
    client = _client(run.short, run.url)
    revocation._remove_unnamed(run.short, client, client.team_state(), dave_id)
    assert _dave_in_log(run) is False


def test_a_removal_made_again_when_the_log_names_them(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """The log lost the removal too, and the laptop, which never saw it, put
    its copy back, Dave in it. The device that holds the removal makes it
    again; its member.add on keys nobody holds stopped it (member_exists)."""
    run = _set_up(server, tmp_path, monkeypatch)
    lg.remove(run, "short desktop", "dave")
    holder(run)
    if type(run.holder) is Desktop:
        run.holder.vault = run.short
    else:
        run.holder.pull()
    _lose_the_log(run.db)
    _client(run.laptop, run.url).pull()  # its push would remove him itself: the server says revoked
    assert _dave_in_log(run) is True
    run.holder.pull()
    assert _dave_in_log(run) is False
    if type(run.holder) is Desktop:
        _nothing_waits(run, run.short)


@pytest.mark.parametrize("client", REMOVERS)
def test_an_invitation_nobody_approved_leaves_no_record(server, tmp_path, monkeypatch, client):  # noqa: F811
    run = _set_up(server, tmp_path, monkeypatch, client)
    eve = {**next(u for u in run.db._storage["users"] if u["id"] == run.ids["dave"]),
           "id": "01JR00000000000000000000EE", "username": "eve", "status": "pending"}
    run.db._storage["users"].append(eve)
    records = len(run.db._storage["team_log"])
    if client == "short desktop":
        revocation.revoke_member(run.short, _client(run.short, run.url), eve["id"])
        _nothing_waits(run, run.short)
    else:
        assert run.tabs[-1].do("revoke", user_id=eve["id"])["error"] is None
        lg.close_tabs(run)
    assert len(run.db._storage["team_log"]) == records
    assert eve["id"] not in {u["id"] for u in run.db._storage["users"] if u["status"] != "revoked"}


@pytest.mark.parametrize("client", REMOVERS)
def test_an_account_nobody_knows_leaves_no_record(server, tmp_path, monkeypatch, client):  # noqa: F811
    run = _set_up(server, tmp_path, monkeypatch, client)
    records, nobody = len(run.db._storage["team_log"]), "01JR00000000000000000000EE"
    if client == "short desktop":
        with pytest.raises(RuntimeError, match="not found"):
            revocation.revoke_member(run.short, _client(run.short, run.url), nobody)
        _nothing_waits(run, run.short)
    else:
        run.tabs[-1].do("revoke", user_id=nobody)
        lg.close_tabs(run)
    assert len(run.db._storage["team_log"]) == records


def test_an_envelope_on_a_key_this_device_does_not_open_is_left_alone(server, tmp_path, monkeypatch):  # noqa: F811
    """The re-key could not be made: a former admin's row of the folder's key
    (R13 d15-sa review 5 B1). Taken for one, every sync failed on it."""
    from sezam.vault import unnamed_removal

    run = _set_up(server, tmp_path, monkeypatch)
    lg.remove(run, "short desktop", "dave")
    client = _client(run.short, run.url)
    client.pull()
    team, dave_id = client.team_state(), run.ids["dave"]
    key = teamlog.current_key(team, run.folder)

    def taken(signer="carol", user_id=dave_id):
        return unnamed_removal.goes_with_their_rekey(client, team, run.ids[signer], user_id, key)

    assert taken() and not taken(user_id=run.ids["bob"])  # Bob is a member
    assert not unnamed_removal.goes_with_their_rekey(client, team, run.ids["carol"], "01JR00000000000000000000EE", key)
    lost_key = "01JR00000000000000000000KK"  # a later key of the folder, which the log does not know
    run.short.db.execute("INSERT INTO deks (id, encrypted_dek, node_id, scope) VALUES (?, ?, ?, 'folder')",
                         (lost_key, b"", run.folder))
    monkeypatch.setattr(type(client._dek_mgr), "unlock_dek", lambda self, dek_id: (_ for _ in ()).throw(KeyError(dek_id)))
    assert not taken()
    noted = pending_states.withdrawn_holder_keys(run.short.db)
    unnamed_removal.note_key_behind(client, team, "01JR00000000000000000000VV", lost_key, dave_id)
    assert pending_states.withdrawn_holder_keys(run.short.db) == noted
    monkeypatch.undo()
    unnamed_removal.note_key_behind(client, team, "01JR00000000000000000000VV", lost_key, dave_id)
    assert pending_states.withdrawn_holder_keys(run.short.db) != noted


# ── a device with the longer log makes its changes again ────────────────


@pytest.mark.parametrize("lies", [False, True], ids=["honest", "status active"])
@pytest.mark.parametrize("saw", [False, True], ids=["laptop behind", "laptop saw"])
@pytest.mark.parametrize("client", REMOVERS)
def test_the_laptop_does_not_let_them_in_again(server, tmp_path, monkeypatch, client, saw, lies):  # noqa: F811
    run = _set_up(server, tmp_path, monkeypatch, client, laptop_saw=saw)
    dave = run.vaults["dave"]
    lg.remove(run, client, "dave")
    if lies:
        _the_server_says_nobody_was_revoked(run)
    assert lg.settle(run) == []
    # A later re-key, on either desktop, gives him nothing either.
    revocation.revoke_member(run.laptop, _client(run.laptop, run.url), run.ids["carol"])
    run.vaults.pop("carol")
    item = _secret(run, run.laptop)
    assert lg.settle(run) == []
    assert _dave_in_log(run) is False and _removals(run.db, run.ids["dave"]) == 1
    assert not _dave_opens(run, dave, item) and _dave_reads(run, dave, item) != "secret"
    for vault in (run.short, run.vaults["bob"]):
        assert _reads(vault, item) == "secret"
    _nothing_waits(run, run.laptop, run.short)


@pytest.mark.parametrize("lies", [False, True], ids=["honest", "hides it"])
def test_no_device_lets_them_in_again(server, tmp_path, monkeypatch, holder, lies):  # noqa: F811
    """Also when the server says nobody was revoked and hides the re-key's archive."""
    run = _set_up(server, tmp_path, monkeypatch, before_loss=holder)
    lg.remove(run, "short desktop", "dave")
    if lies:
        _the_server_says_nobody_was_revoked(run)
        objects = run.db._storage["vault_objects"]
        objects[:] = [o for o in objects if o["object_type"] != "dek_archive"]
    run.holder.pull()
    assert _dave_in_log(run) is False and _removals(run.db, run.ids["dave"]) == 1


def test_a_grant_queued_before_the_removal_goes_with_it(server, tmp_path, monkeypatch):  # noqa: F811
    """The laptop followed the shorter log while Dave was no news there: his
    member.add and grant were queued to be made again, and he was removed
    before they went out."""
    run = _set_up(server, tmp_path, monkeypatch)
    dave = run.vaults["dave"]
    revocation.grant_member(run.short, _client(run.short, run.url), run.ids["bob"], run.folder, "write",
                            confirm_fingerprint=lambda _fp: True)
    client = _client(run.laptop, run.url)
    client.pull()
    assert [kind for kind, _data in client.pending_team_changes()] == ["member.add", "access.set"]
    lg.remove(run, "short desktop", "dave")
    assert lg.settle(run) == []
    assert _dave_in_log(run) is False
    assert not _dave_opens(run, dave, _secret(run, run.laptop))
    _nothing_waits(run, run.laptop)


@pytest.mark.parametrize("client", REMOVERS)
def test_a_folder_the_log_lost_with_them_is_not_frozen(server, tmp_path, monkeypatch, client):  # noqa: F811
    """G was made and shared with Dave in the lost part. The removal re-keys
    it though the log does not name it; the laptop makes its record again with
    the key it had, and both devices write on the new one."""
    def before(run):
        run.g = run.laptop.create_node("G")
        _client(run.laptop, run.url).push()
        run.items["old"] = run.laptop.create_entry(run.g, "old", lg.pw("old"))
        lg._give(run, "dave", run.g, "write")
        _sync(run.vaults["dave"], run.url)

    run = _set_up(server, tmp_path, monkeypatch, client, before_loss=before)
    dave = run.vaults["dave"]
    lg.remove(run, client, "dave")
    assert lg.settle(run) == []
    for vault, name in ((run.laptop, "one"), (run.short, "two")):
        item = vault.create_entry(run.g, name, lg.pw(name))
        assert lg.settle(run) == []
        assert lg.sealed_with(lg.row(run, item)) == teamlog.current_key(_state(run.db), run.g)
        assert not _dave_opens(run, dave, item)
        assert _reads(run.laptop, item) == _reads(run.short, item) == name
    revocation.grant_member(run.laptop, _client(run.laptop, run.url), run.ids["carol"], run.g, "read",
                            confirm_fingerprint=lambda _fp: True)
    _sync(run.vaults["carol"], run.url)
    assert _reads(run.vaults["carol"], run.items["old"]) == "old"


def _removed_and_let_in_again(run) -> None:
    client = _client(run.laptop, run.url)
    member = client.team_state().members[run.ids["dave"]]
    revocation.revoke_member(run.laptop, client, run.ids["dave"])
    _client(run.laptop, run.url).append_team_log([("member.add", {
        "user_id": run.ids["dave"], "signing_pk": member.signing_pk, "encryption_pk": member.encryption_pk,
        "role": "member"})])
    lg._give(run, "dave", run.folder, "write")
    _sync(run.vaults["dave"], run.url)


def test_a_readmission_the_log_lost_is_not_made_again(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """The lost records name an earlier removal of his, so this one's record is
    no news to the device."""
    def before(run):
        _removed_and_let_in_again(run)
        holder(run)

    run = _set_up(server, tmp_path, monkeypatch, before_loss=before)
    lg.remove(run, "short desktop", "dave")
    run.holder.pull()
    assert _dave_in_log(run) is False


@pytest.mark.parametrize("client", REMOVERS)
def test_a_member_removed_and_let_in_again_in_the_lost_part(server, tmp_path, monkeypatch, client):  # noqa: F811
    """His envelope is on the lost re-key's key, whose archive opens the
    folder's current one; the laptop signed it, as it did the lost records."""
    run = _set_up(server, tmp_path, monkeypatch, client, before_loss=_removed_and_let_in_again)
    dave = run.vaults["dave"]
    if client == "short desktop":
        lg.remove(run, client, "dave")
    else:
        run.tabs[-1].do("revoke", user_id=run.ids["dave"])  # names the lost key it leaves on Dave's items
        lg.close_tabs(run)
        run.vaults.pop("dave")
    assert _dave_in_log(run) is False
    assert not _dave_opens(run, dave, _secret(run, run.short, "one"))
    assert lg.settle(run) == []
    keys = len(_state(run.db).folders[run.folder])
    for vault, name in ((run.laptop, "two"), (run.short, "three")):
        assert not _dave_opens(run, dave, _secret(run, vault, name))
    assert lg.settle(run) == []
    assert _dave_in_log(run) is False
    assert len(_state(run.db).folders[run.folder]) == keys  # one re-key, not one per sync


def test_another_member_who_saw_the_lost_part_follows(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """Bob's device waited for the admin's laptop to make Dave's records
    again, which it never does."""
    def before(run):
        holder(run, "bob")
        run.holder.pull()

    run = _set_up(server, tmp_path, monkeypatch, before_loss=before)
    lg.remove(run, "short desktop", "dave")
    item = _secret(run, run.short)
    run.holder.pull()
    if isinstance(run.holder, Page):
        view = run.holder.tab.do("refresh")["view"]
        assert item in {entry["id"] for entry in view["entries"]}
    elif type(run.holder) is Desktop:
        assert _reads(run.vaults["bob"], item) == "secret"
    assert lg.settle(run) == []
    run.holder.pull()


def _the_role_goes_to(run, holder, name) -> None:
    hand_over_admin(run.laptop, _client(run.laptop, run.url), run.ids[name], lambda _fp: True)
    if name == "carol":
        run.handed = sorted(run.db._storage["team_log"], key=lambda r: r["seq"])
    holder(run, "bob")
    run.holder.pull()
    _the_server_restores_the_roles(run)


def test_another_member_who_saw_the_hand_over_follows(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """Review 2 B3: the admin's own step down belongs to the hand-over to the
    removed member: nobody makes it again, and Bob waited for it for good."""
    run = _set_up(server, tmp_path, monkeypatch, before_loss=lambda run: _the_role_goes_to(run, holder, "dave"))
    lg.remove(run, "short desktop", "dave")
    assert lg.settle(run, order=("laptop", "short")) == []
    item = _secret(run, run.short)
    run.holder.pull()
    if type(run.holder) is Desktop:
        assert _reads(run.vaults["bob"], item) == "secret"
    assert _state(run.db).members[run.laptop.db.get_meta("user_id")].role == "admin"


def test_another_member_waits_for_what_the_new_admin_signed(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """A former admin cannot undo a hand-over, with the server's help, once
    the new admin did anything: that record is nobody else's to leave out."""
    def before(run):
        dave = run.vaults["dave"]
        hand_over_admin(run.laptop, _client(run.laptop, run.url), run.ids["dave"], lambda _fp: True)
        _sync(dave, run.url)
        revocation.grant_member(dave, _client(dave, run.url), run.ids["bob"], run.folder, "write",
                                confirm_fingerprint=lambda _fp: True)
        holder(run, "bob")
        run.holder.pull()
        _the_server_restores_the_roles(run)

    run = _set_up(server, tmp_path, monkeypatch, before_loss=before)
    lg.remove(run, "short desktop", "dave")
    with pytest.raises(RuntimeError, match="once its author makes that change again"):
        run.holder.pull()


def test_half_a_hand_over_to_a_member_still_there_is_waited_for(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """The role went to Carol, whom nobody removed. The server drops the
    former admin's step down, and that admin takes the role back from her. A
    record before it moves the hand-over's own first half past the fork."""
    run = _set_up(server, tmp_path, monkeypatch, before_loss=lambda run: _the_role_goes_to(run, holder, "carol"))
    log = run.handed
    assert [teamlog.parse_body(r["body"])["type"] for r in log[-2:]] == ["member.role", "member.role"]
    state = teamlog.replay([{"body": r["body"], "sig": r["sig"]} for r in log[:-2]])
    served = log[:-2]
    for kind, data in (("access.set", {"folder": run.ops, "user_id": run.ids["bob"], "level": "write"}),
                       ("member.role", {"user_id": run.ids["carol"], "role": "admin"}),
                       ("member.role", {"user_id": run.ids["carol"], "role": "member"})):
        record = teamlog.sign_record(teamlog.next_body(state, kind, run.laptop.db.get_meta("user_id"), data),
                                     run.laptop.keypair.to_nacl_signing_key())
        state = teamlog.replay([record], state)
        served.append({**log[-1], **record, "seq": len(served), "hash": teamlog.record_hash(record)})
    run.db._storage["team_log"] = served
    _forget_server_cache()
    with pytest.raises(RuntimeError, match="once its author makes that change again"):
        run.holder.pull()


def test_another_member_still_waits_for_the_other_lost_changes(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """Only what gave the removed member something is moot (R16-H1): what the
    log lost of anybody else is still waited for, until the laptop makes it again."""
    def before(run):
        lg._give(run, "carol", run.ops, "read")
        holder(run, "bob")
        run.holder.pull()

    run = _set_up(server, tmp_path, monkeypatch, before_loss=before)
    lg.remove(run, "short desktop", "dave")
    with pytest.raises(RuntimeError, match="once its author makes that change again"):
        run.holder.pull()
    _sync(run.laptop, run.url)
    assert _state(run.db).access[run.ops][run.ids["carol"]] == "read"
    run.holder.pull()


def test_somebody_elses_removal_keeps_nobody_out(server, tmp_path, monkeypatch, holder):  # noqa: F811
    run = _set_up(server, tmp_path, monkeypatch, before_loss=holder)
    lg.remove(run, "short desktop", "carol")
    run.holder.pull()
    assert _dave_in_log(run) is True
    assert _state(run.db).access[run.folder][run.ids["dave"]] == "write"


def test_an_account_that_is_no_admin_any_more_still_follows(server, tmp_path, monkeypatch, holder):  # noqa: F811
    run = _set_up(server, tmp_path, monkeypatch, before_loss=holder)
    hand_over_admin(run.short, _client(run.short, run.url), run.ids["carol"], lambda _fp: True)
    run.holder.pull()
    assert _dave_in_log(run) is None


def test_the_servers_revoked_alone_removes_nobody(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """The status is the server's word: no device signs or leaves out anything for it."""
    run = _set_up(server, tmp_path, monkeypatch, before_loss=holder)
    lg.remove(run, "short desktop", "carol")
    next(u for u in run.db._storage["users"] if u["id"] == run.ids["dave"])["status"] = "revoked"
    run.holder.pull()
    assert _dave_in_log(run) is True and _removals(run.db, run.ids["dave"]) == 0


def _let_in_again_after_a_kept_removal(server, tmp_path, monkeypatch):  # noqa: F811
    url, db = server
    laptop, short = _two_devices(url, tmp_path)
    client = _client(laptop, url)
    folder = _folder(laptop)
    client.push()
    ids = {}
    for name in ("dave", "carol"):
        ids[name], vault = _join(url, client, tmp_path, monkeypatch, name)
        revocation.grant_member(laptop, client, ids[name], folder, "read", confirm_fingerprint=lambda _fp: True)
        _sync(vault, url)
        vault.lock()
    member = client.team_state().members[ids["dave"]]
    revocation.revoke_member(laptop, client, ids["dave"])
    _sync(short, url)
    client.append_team_log([
        ("member.add", {"user_id": ids["dave"], "signing_pk": member.signing_pk,
                        "encryption_pk": member.encryption_pk, "role": "member"}),
        ("access.set", {"folder": folder, "user_id": ids["dave"], "level": "read"}),
    ])
    run = SimpleNamespace(url=url, db=db, laptop=laptop, short=short, folder=folder, ids=ids, tabs=[],
                          vaults={}, tmp_path=tmp_path)
    return run


@pytest.mark.parametrize("client", REMOVERS)
def test_a_member_the_log_removed_once_is_removed_again(server, tmp_path, monkeypatch, client):  # noqa: F811
    """Dave was let in again in the lost part: the log holds him as removed,
    his account is active. The laptop made the readmission again. Asked once
    more, nothing is signed: the log and the server agree."""
    run = _let_in_again_after_a_kept_removal(server, tmp_path, monkeypatch)
    _lose_the_log(run.db)
    _sync(run.short, run.url)
    assert _dave_in_log(run) is False
    next(u for u in run.db._storage["users"] if u["id"] == run.ids["dave"])["status"] = "active"
    own = _state(run.db).members[run.ids["dave"]].signing_pk

    def remove():
        if client == "short desktop":
            revocation.revoke_member(run.short, _client(run.short, run.url), run.ids["dave"])
        else:
            lg.open_page(run, client)
            assert run.tabs[-1].do("revoke", user_id=run.ids["dave"])["error"] is None
            lg.close_tabs(run)

    remove()
    _sync(run.laptop, run.url)
    _sync(run.laptop, run.url)
    assert _dave_in_log(run) is False and _removals(run.db, run.ids["dave"]) == 2
    assert _state(run.db).members[run.ids["dave"]].signing_pk == own  # not retired by his own removal
    remove()
    assert _removals(run.db, run.ids["dave"]) == 2


def test_a_readmission_lost_right_after_one_the_pair_repeats(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """The log names Dave as removed, so the pair's member.add is on his own
    keys: byte for byte the first lost record, and the fork lies between the
    two records of the pair. After it he was removed and let in once more."""
    run = _let_in_again_after_a_kept_removal(server, tmp_path, monkeypatch)
    dave_id, client = run.ids["dave"], _client(run.laptop, run.url)
    member = client.team_state().members[dave_id]
    revocation.revoke_member(run.laptop, client, dave_id)
    client.append_team_log([
        ("member.add", {"user_id": dave_id, "signing_pk": member.signing_pk,
                        "encryption_pk": member.encryption_pk, "role": "member"}),
        ("access.set", {"folder": run.folder, "user_id": dave_id, "level": "read"}),
    ])
    lost = {r["hash"] for r in run.db._storage["team_log"]}
    holder(run)
    _lose_the_log(run.db)
    _sync(run.short, run.url)
    kept = len(run.db._storage["team_log"])
    next(u for u in run.db._storage["users"] if u["id"] == dave_id)["status"] = "active"
    revocation.revoke_member(run.short, _client(run.short, run.url), dave_id)
    log = sorted(run.db._storage["team_log"], key=lambda r: r["seq"])
    assert [r["hash"] in lost for r in log[kept:kept + 2]] == [True, False]
    run.holder.pull()
    assert _dave_in_log(run) is False


def test_a_member_the_log_knows_is_added_again_as_before(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """Dave was removed (a re-key carries his tag for good) and let in again
    in the lost part; the server restored his account as revoked."""
    run = _let_in_again_after_a_kept_removal(server, tmp_path, monkeypatch)
    db, short, url, ids = run.db, run.short, run.url, run.ids
    holder(run)
    _lose_the_log(db)
    _sync(short, url)
    revocation.revoke_member(short, _client(short, url), ids["carol"])
    assert not _state(db).members[ids["dave"]].active
    run.holder.pull()
    assert _state(db).members[ids["dave"]].active


def test_a_readmission_past_a_removal_the_log_names_is_made_again_as_before(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """The served log named Dave, so its removal may be the very one this
    device lost and answered with letting him in again (R17-N8, finding 691)."""
    def before(run):
        _removed_and_let_in_again(run)
        holder(run)

    run = lg.set_up(server, tmp_path, monkeypatch, grant="raised", before_loss=before)
    lg.remove(run, "short desktop", "dave")
    run.holder.pull()
    assert _dave_in_log(run) is True


def test_a_hand_over_to_the_removed_member_goes_whole(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """Dave got the admin role in the lost part. Half of it (this account a
    plain member) made again would leave the team without an admin; refused,
    it took the rest of what was lost with it."""
    def before(run):
        run.g = run.laptop.create_node("G")
        _client(run.laptop, run.url).push()
        lg._give(run, "carol", run.g, "read")
        hand_over_admin(run.laptop, _client(run.laptop, run.url), run.ids["dave"], lambda _fp: True)
        holder(run)
        _the_server_restores_the_roles(run)

    run = _set_up(server, tmp_path, monkeypatch, before_loss=before)
    lg.remove(run, "short desktop", "dave")
    run.holder.pull()
    state = _state(run.db)
    assert _dave_in_log(run) is False
    assert state.members[run.laptop.db.get_meta("user_id")].role == "admin"
    assert state.access[run.g][run.ids["carol"]] == "read"
    _nothing_waits(run, run.laptop)


# ── a member who holds no folder; letting them in again ─────────────────


def _no_folder(server, tmp_path, monkeypatch, device=None):  # noqa: F811
    """Dave joined in the lost part and holds no folder: his removal re-keys nothing."""
    url, db = server
    laptop, short = _two_devices(url, tmp_path)
    client = _client(laptop, url)
    folder = _folder(laptop)
    client.push()
    carol_id, _carol = _join(url, client, tmp_path, monkeypatch, "carol")
    revocation.grant_member(laptop, client, carol_id, folder, "read", confirm_fingerprint=lambda _fp: True)
    _sync(short, url)
    dave_id, dave = _join(url, client, tmp_path, monkeypatch, "dave")
    add_member(laptop, client, dave_id, lambda _fp: True)
    run = SimpleNamespace(url=url, db=db, laptop=laptop, short=short, folder=folder, tmp_path=tmp_path,
                          ids={"dave": dave_id}, vaults={"dave": dave})
    if device is not None:
        device(run)
    _lose_the_log(db)
    _sync(short, url)
    revocation.revoke_member(short, _client(short, url), dave_id)
    return run


def test_a_member_without_a_folder_stays_removed(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """With no record of the removal the longer log went back whole, Dave in it."""
    run = _no_folder(server, tmp_path, monkeypatch, holder)
    run.holder.pull()
    assert _dave_in_log(run) is False


def test_letting_them_in_again_gives_them_the_keys(server, tmp_path, monkeypatch):  # noqa: F811
    """Trap 2 of the challenge: the removal leaves nothing behind that a new invitation meets."""
    from sezam.vault import unnamed_removal

    run = _set_up(server, tmp_path, monkeypatch)
    dave = run.vaults["dave"]
    lg.remove(run, "short desktop", "dave")
    assert lg.settle(run) == []
    before = _secret(run, run.short, "before")
    client = _client(run.short, run.url)
    assert run.ids["dave"] in unnamed_removal.unnamed(run.short.db)
    client.append_team_log([("member.add", {"user_id": run.ids["dave"], "signing_pk": dave.keypair.signing_pk.hex(),
                                            "encryption_pk": dave.keypair.encryption_pk.hex(), "role": "member"})])
    revocation.grant_member(run.short, client, run.ids["dave"], run.folder, "read", confirm_fingerprint=lambda _fp: True)
    assert lg.settle(run) == []
    assert run.ids["dave"] not in unnamed_removal.unnamed(run.short.db)
    revocation.revoke_member(run.short, _client(run.short, run.url), run.ids["carol"])
    run.vaults.pop("carol")
    after = _secret(run, run.laptop, "after")
    _client(dave, run.url).pull()
    assert _reads(dave, before) == "before" and _reads(dave, after) == "after"
    assert _dave_in_log(run) is True
