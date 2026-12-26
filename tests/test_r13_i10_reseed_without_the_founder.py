"""R13 i10: the founder handed the admin role over and is gone; the server loses its database.

Dave, the only admin, fills the empty server from his desktop. On bbd8f96
nobody could bring the team back:

* the server refused the team log ("a restored genesis names a founder with no
  account here"), and only the founder's own device could have made that row;
* with the log back, every folder the founder had shared stayed on Dave's
  desktop: it hangs below the founder's own root, which only the founder can
  send, and the server takes nothing live below a folder it does not hold.
  Dave could neither move nor rename it, and his next full resync dropped it;
* the server's own second copy of the log came back only for the founder.

The log goes back only from this server's admin who is also the admin the log
ends with, on his own keys, every record verified. The founder comes back as
what that log says: a member, or not at all.
"""

from __future__ import annotations

import copy

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from sezam import cli, teamlog
from sezam.vault import rekey_net, revocation, team_log_local
from sezam.vault.personal_root import is_personal_root
from sezam.vault.reseed import ReseedError, rejoin_server, reseed_server
from sezam.vault.sync_common import ServerError
from sezam.vault.team_migration import confirm_founder, hand_over_admin
from tests.test_ai_r3_reseed import _wipe
from tests import test_r13_rotation_meets_a_key_the_log_lost as joining
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (fixture)
from tests.test_inv2_restore_within_append import (
    IDS, REFUSED, Forger, Honest, Keys, NormalPath, _active, _db, _rotation, _set_keys, restore,
)
from tests.test_r13_restore_requeued_rekey import _restore
from tests.test_r13_rotation_meets_a_key_the_log_lost import _join
from tests.test_server_spec import delete_only_the_log
from tests.test_team_log_desktop import _confirm_founder, _forget_server_cache


def _pw(value: str) -> list[dict]:
    return [{"key": "password", "value": value}]


def _yes(_fingerprint) -> bool:
    return True


ADMINS = "for the admin alone"


class Story:
    """The founder shares a folder with Dave and Carol, everyone writes in it,
    and the founder makes Dave the admin."""

    def __init__(self, server, tmp_path, monkeypatch):  # noqa: F811
        self.url, self.db = server
        self.tmp_path, self.monkeypatch = tmp_path, monkeypatch
        self.items: dict[str, str] = {}
        self.founder = _vault(tmp_path / "founder", "founder")
        self.founder.create_node("The founder's own")
        cli._server_connect_flow(self.url, self.founder, PASSWORD)
        self.founder_id = self.founder.db.get_meta("user_id")
        self.before_dave = copy.deepcopy(self.db._storage)
        client = self.client(self.founder)
        self.dave_id, self.dave = self.join(client, "dave")
        self.carol_id, self.carol = self.join(client, "carol")
        client.push()
        self.shared = self.founder.create_node("Shared")
        # A folder in it from before it was shared: a key of its own, not given to the members.
        self.inner = self.founder.create_node("Inner", self.shared)
        for member in (self.dave_id, self.carol_id):
            self.grant(self.founder, member, self.shared)
        self.add(self.founder, self.shared, "of the founder")
        self.sub = self.founder.create_node("Sub", self.shared)
        self.add(self.founder, self.sub, "deep")
        self.add(self.founder, self.inner, ADMINS)
        self.sync(self.dave, self.carol)
        self.add(self.carol, self.shared, "of Carol")
        self.sync(self.founder, self.dave)

    def join(self, client, name):
        user_id, vault = _join(self.url, client, self.tmp_path, self.monkeypatch, name)
        client.append_team_log([("member.add", {
            "user_id": user_id, "signing_pk": bytes(vault.keypair.signing_pk).hex(),
            "encryption_pk": bytes(vault.keypair.encryption_pk).hex(), "role": "member"})])
        _confirm_founder(self.founder, vault)
        return user_id, vault

    def client(self, vault):
        return _client(vault, self.url)

    def grant(self, admin, user_id, folder) -> None:
        revocation.grant_member(admin, self.client(admin), user_id, folder, "write", confirm_fingerprint=_yes)

    def add(self, vault, folder: str, name: str) -> None:
        self.items[name] = vault.create_entry(folder, name, _pw(name))
        assert self.client(vault).push()["conflicts"] == []

    def sync(self, *vaults) -> None:
        for vault in vaults:
            client = self.client(vault)
            client.pull()
            revocation.push_with_queued_revocations(vault, client)

    def hand_over(self) -> None:
        hand_over_admin(self.founder, self.client(self.founder), self.dave_id, _yes)

    def dave_leads(self, removed: bool) -> None:
        self.hand_over()
        self.sync(self.dave)
        own = self.dave.create_node("Dave's")
        self.grant(self.dave, self.carol_id, own)
        self.add(self.dave, own, "of Dave")
        if removed:
            revocation.revoke_member(self.dave, self.client(self.dave), self.founder_id)
        self.sync(self.dave, self.carol)

    def lose_the_server(self) -> None:
        _wipe(self.db)
        _forget_server_cache()

    def reseed(self) -> None:
        assert reseed_server(self.dave, self.url, PASSWORD)["conflicts"] == []

    def resync(self, vault) -> dict:
        return self.client(vault).full_resync(confirmed=True)

    def on_server(self) -> set[str]:
        live = {o["id"] for o in self.db._storage["vault_objects"] if not o["is_deleted"]}
        return {name for name, item in self.items.items() if item in live}

    def reads(self, vault) -> bool:
        """Everything the log lets the account read."""
        return all(vault.get_field_value(item, "password") == name for name, item in self.items.items()
                   if name != ADMINS or vault is not self.carol)

    def account(self, user_id) -> dict | None:
        return next((row for row in self.db._storage["users"] if row["id"] == user_id), None)

    def log(self) -> list[str]:
        return [row["hash"] for row in sorted(self.db._storage["team_log"], key=lambda row: row["seq"])]


@pytest.fixture
def story(server, tmp_path, monkeypatch):  # noqa: F811
    story = Story(server, tmp_path, monkeypatch)
    yield story
    for vault in (story.founder, story.dave, story.carol):
        vault.lock()


# -- The whole story ----------------------------------------------------------


@pytest.mark.parametrize("removed", [False, True], ids=["left", "removed"])
def test_the_only_admin_brings_the_whole_team_back(story, removed):
    story.dave_leads(removed)
    log, items = story.log(), set(story.items)
    story.lose_the_server()

    story.reseed()

    assert story.log() == log
    assert story.on_server() == items == {"of the founder", "deep", ADMINS, "of Carol", "of Dave"}
    assert story.account(story.founder_id) is None
    assert int(story.account(story.dave_id)["is_admin"]) == 1
    # The folder's name was sealed with the founder's root key: he is told.
    assert any("rename the folder" in line and story.shared in line for line in rekey_net.stay_lines(story.dave.db))
    story.dave.rename_node(story.shared, "Shared again")
    story.sync(story.dave)
    assert rekey_net.stay_lines(story.dave.db) == []

    rejoin_server(story.carol, story.url, PASSWORD)
    story.sync(story.dave)
    story.resync(story.carol)
    assert story.reads(story.carol)
    story.add(story.carol, story.shared, "Carol writes on")
    story.add(story.dave, story.sub, "Dave writes on")
    story.resync(story.dave)  # step 3 of the recovery, here too: nothing goes
    story.sync(story.carol, story.dave)
    assert story.reads(story.carol) and story.reads(story.dave)

    new = _vault(story.tmp_path / "new", "dave")
    cli._server_connect_flow(story.url, new, PASSWORD)
    # As before the loss; Dave's old desktop shows the founder's fingerprint.
    confirm_founder(new, story.client(new), story.founder.keypair.fingerprint)
    story.client(new).pull()
    assert story.reads(new)
    assert {"Shared again", "Dave's"} <= {node["name"] for node in new.list_nodes()}
    new.lock()


def test_a_founder_who_is_a_member_now_comes_back_as_one(story):
    story.dave_leads(removed=False)
    story.lose_the_server()
    story.reseed()

    rejoin_server(story.founder, story.url, PASSWORD)

    assert (story.account(story.founder_id)["is_admin"], story.account(story.founder_id)["status"]) == (0, "active")
    story.sync(story.founder, story.dave, story.founder)
    team = story.client(story.founder).team_state()
    assert teamlog.is_admin(team, story.dave_id) and not teamlog.is_admin(team, story.founder_id)
    assert int(story.account(story.founder_id)["is_admin"]) == 0
    with pytest.raises(RuntimeError, match="Only the team log's admin"):
        hand_over_admin(story.founder, story.client(story.founder), story.carol_id, _yes)
    # He had the folder as the admin only; Dave shares it with him as with anyone.
    story.grant(story.dave, story.founder_id, story.shared)
    story.sync(story.dave)
    story.resync(story.founder)
    assert story.founder.get_field_value(story.items["of Carol"], "password") == "of Carol"
    assert "The founder's own" in {node["name"] for node in story.founder.list_nodes()}
    story.add(story.founder, story.shared, "of a member")
    story.sync(story.dave)
    assert story.reads(story.dave)


def test_a_removed_founder_stays_out(story):
    story.dave_leads(removed=True)
    story.lose_the_server()
    story.reseed()
    with pytest.raises(ReseedError, match="Rejoin proof rejected") as refused:
        rejoin_server(story.founder, story.url, PASSWORD)
    assert "reseed" not in str(refused.value)
    assert story.account(story.founder_id) is None


def test_the_role_changed_hands_and_the_re_key_it_owes_was_not_made_yet(story):
    """The folders are still on the founder's keys, which the emptied server
    takes from nobody else: the re-key brings them, below Dave's root."""
    story.hand_over()
    story.client(story.dave).pull()
    items = set(story.items)
    story.lose_the_server()
    story.reseed()
    story.sync(story.dave)
    assert story.on_server() == items
    rejoin_server(story.carol, story.url, PASSWORD)
    story.sync(story.dave)
    story.resync(story.carol)
    assert story.reads(story.carol) and story.reads(story.dave)


def test_the_log_goes_whole_when_it_is_longer_than_one_upload(story, monkeypatch):
    """A first part of it ends before the handover, with the founder as admin."""
    story.dave_leads(removed=False)
    log = story.log()
    story.lose_the_server()
    monkeypatch.setattr(team_log_local, "TEAM_LOG_APPEND_MAX", 2)
    story.reseed()
    assert story.log() == log
    rejoin_server(story.carol, story.url, PASSWORD)

    def longest_part(vault, kept: int) -> int:
        delete_only_the_log(story.db, kept)
        story.db._storage["vault_team_log_copy"][:] = []
        _forget_server_cache()
        client, parts = story.client(vault), []
        request = client._request

        def spy(method, path, body=None, *args, **kwargs):
            if path.endswith("/restore"):
                parts.append(len(body["records"]))
            return request(method, path, body, *args, **kwargs)
        monkeypatch.setattr(client, "_request", spy)
        try:
            client.pull()
        except RuntimeError:
            assert vault is story.carol  # a member founds nothing; nor does it send all at once
        return max(parts)
    assert longest_part(story.dave, 1) == 2  # onto a part of it: in parts, as before
    assert story.log() == log
    assert longest_part(story.carol, 0) == 2


@pytest.mark.parametrize("knows_the_handover", [True, False])
def test_daves_other_desktop_brings_what_the_reseeding_laptop_never_saw(
        server, tmp_path, monkeypatch, knows_the_handover):  # noqa: F811
    """R13 i9 with the founder gone. A laptop from before the handover cannot
    put the log back; the desktop that knows it does, and the reseed goes on."""
    laptop = _vault(tmp_path / "laptop", "dave")

    class WithALaptop(Story):
        def join(self, client, name):
            user_id, vault = super().join(client, name)
            if name == "dave":
                cli._server_connect_flow(self.url, laptop, PASSWORD)
                _confirm_founder(self.founder, laptop)
                self.client(laptop).pull()
            return user_id, vault

    story = WithALaptop(server, tmp_path, monkeypatch)
    story.dave_leads(removed=False)
    items = set(story.items)
    if knows_the_handover:
        story.client(laptop)._refresh_team_log()
    story.lose_the_server()
    if not knows_the_handover:
        with pytest.raises(RuntimeError, match="team log"):
            reseed_server(laptop, story.url, PASSWORD)
        assert story.log() == []
        story.client(story.dave).pull()
    else:
        assert reseed_server(laptop, story.url, PASSWORD)["conflicts"] == []
    story.resync(story.dave)
    story.sync(story.dave)
    assert story.on_server() == items
    if not knows_the_handover:
        assert reseed_server(laptop, story.url, PASSWORD)["conflicts"] == []
    story.sync(laptop)
    assert story.reads(laptop) and story.reads(story.dave)
    for vault in (laptop, story.founder, story.dave, story.carol):
        vault.lock()


# -- Other ways to a server without the founder's account ---------------------


def test_a_backup_from_the_middle_of_the_reseed_gets_the_log_from_dave(story):
    """Dave's account and no log: the first pull of any device of his."""
    story.dave_leads(removed=True)
    log = story.log()
    story.lose_the_server()
    story.reseed()
    for table in ("team_log", "vault_team_log_copy"):
        story.db._storage[table][:] = []
    _forget_server_cache()
    story.client(story.dave).pull()
    assert story.log() == log
    assert story.account(story.founder_id) is None


def test_the_servers_own_copy_of_the_log_comes_back_without_the_founder(story):
    story.dave_leads(removed=False)
    story.lose_the_server()
    story.reseed()
    log = story.log()
    delete_only_the_log(story.db)
    _forget_server_cache()
    cli._server_request(story.url, "POST", "/api/auth/challenge", {"username": "dave"})
    assert story.log() == log


@pytest.mark.parametrize("who", ["a member", "another admin", "revoked", "other keys", "nobody"])
def test_a_server_emptied_for_a_new_team_does_not_get_the_old_log_by_itself(story, who):
    story.dave_leads(removed=False)
    row = dict(story.account(story.carol_id if who == "a member" else story.dave_id), is_admin=1)
    if who == "another admin":
        row["id"] = "0N" + "0" * 24
    if who == "revoked":
        row["status"] = "revoked"
    if who == "other keys":
        row["encryption_pk"] = b"\x07" * 32
    delete_only_the_log(story.db)
    story.db._storage["users"][:] = [] if who == "nobody" else [row]
    _forget_server_cache()
    cli._server_request(story.url, "POST", "/api/auth/challenge", {"username": "dave"})
    assert story.log() == []


def test_a_backup_older_than_daves_account_names_the_way_out(story):
    """Its log does not know him and nobody else can sign in and put it back."""
    story.dave_leads(removed=False)
    _restore(story.db, story.before_dave)
    _forget_server_cache()
    with pytest.raises(ReseedError, match="starts it on a new empty database.*'sezam server reseed'"):
        rejoin_server(story.dave, story.url, PASSWORD)
    with pytest.raises(ReseedError) as member:  # who has a rejoin, not a reseed, to run
        rejoin_server(story.carol, story.url, PASSWORD)
    assert "reseed" not in str(member.value)
    from sezam.vault.reseed import _way_out_of_an_older_log
    assert _way_out_of_an_older_log(story.dave.db, ServerError(503, "{}")) == ""


# -- Which folders move --------------------------------------------------------


def test_only_team_folders_the_admin_answers_for_move(story):
    from sezam.vault.team_folders_home import bring_team_folders_home

    db, dek_mgr = story.dave.db, story.dave.dek_mgr
    assert bring_team_folders_home(db, dek_mgr) == []  # a member's device moves nothing
    story.dave_leads(removed=False)
    where = {r["id"]: r["parent_id"] for r in db.fetchall("SELECT id, parent_id FROM nodes")}
    root = db.get_meta("root_node_id")
    db.execute("UPDATE nodes SET is_deleted = 1 WHERE id = ?", (story.shared,))
    assert bring_team_folders_home(db, dek_mgr) == []  # the trash stays where it is
    db.execute("UPDATE nodes SET is_deleted = 0 WHERE id = ?", (story.shared,))
    version = db.fetchone("SELECT version FROM nodes WHERE id = ?", (story.shared,))["version"]
    db.execute("INSERT OR REPLACE INTO object_sent_version (object_id, version, payload_hash) VALUES (?, ?, '')",
               (story.shared, version + 5))
    # One inside a team folder goes with that one, on whoever's key.
    foreign = db.get_meta_json("foreign_dek_ids") or []
    shared_key = db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (story.shared,))["dek_id"]
    db.set_meta_json("foreign_dek_ids", [*foreign, shared_key])
    assert story.inner in story.client(story.dave).team_state().folders
    assert bring_team_folders_home(db, dek_mgr) == [story.shared]
    after = {r["id"]: r["parent_id"] for r in db.fetchall("SELECT id, parent_id FROM nodes")}
    assert after == {**where, story.shared: root}
    assert db.fetchone("SELECT version FROM nodes WHERE id = ?", (story.shared,))["version"] == version + 6
    assert bring_team_folders_home(db, dek_mgr) == []


def test_an_admin_who_only_rejoins_moves_nothing(story):
    """The server that lost his account's row still has the founder's folder."""
    story.dave_leads(removed=False)
    where = {r["id"]: r["parent_id"] for r in story.dave.db.fetchall("SELECT id, parent_id FROM nodes")}
    for table, column in (("users", "id"), ("sync_state", "user_id")):
        story.db._storage[table][:] = [r for r in story.db._storage[table] if r[column] != story.dave_id]
    rejoin_server(story.dave, story.url, PASSWORD)
    assert {r["id"]: r["parent_id"] for r in story.dave.db.fetchall("SELECT id, parent_id FROM nodes")} == where


def test_they_move_into_no_personal_folder(server, tmp_path, monkeypatch):  # noqa: F811
    """Dave filled his vault before he joined: that tree is his alone."""
    make = joining._vault

    def filled(path, name):
        vault = make(path, name)
        if name == "dave":
            vault.create_entry(vault.create_node("Before"), "mine", _pw("mine"))
        return vault
    monkeypatch.setattr(joining, "_vault", filled)
    story = Story(server, tmp_path, monkeypatch)
    story.dave_leads(removed=False)
    story.lose_the_server()
    story.reseed()
    db = story.dave.db
    above = db.fetchone("SELECT parent_id FROM nodes WHERE id = ?", (story.shared,))["parent_id"]
    assert above == db.get_meta("root_node_id") and not is_personal_root(db, story.dave.dek_mgr, above)
    rejoin_server(story.carol, story.url, PASSWORD)
    story.sync(story.dave)
    story.resync(story.carol)
    assert story.on_server() == set(story.items) and story.reads(story.carol) and story.reads(story.dave)
    assert "Before" not in {node["name"] for node in story.carol.list_nodes()}
    for vault in (story.founder, story.dave, story.carol):
        vault.lock()


def test_a_folder_whose_name_opens_keeps_it(story):
    from sezam.vault.team_folders_home import bring_team_folders_home

    story.dave_leads(removed=False)
    db, dek_mgr = story.dave.db, story.dave.dek_mgr
    bring_team_folders_home(db, dek_mgr)
    story.dave.rename_node(story.shared, "Its name")
    foreign_root = story.founder.db.get_meta("root_node_id")
    db.execute("UPDATE nodes SET parent_id = ? WHERE id = ?", (foreign_root, story.shared))
    db.execute("DELETE FROM vault_meta WHERE key = ?", (rekey_net.STAY_META,))
    assert bring_team_folders_home(db, dek_mgr) == [story.shared]
    assert "Its name" in {node["name"] for node in story.dave.list_nodes()}
    assert rekey_net.stay_lines(db) == []


# -- Who may put the log back (the server's rule alone) -----------------------


@pytest.fixture
def history():
    """A founds, B leads for a while, C is the admin; then no log and no A."""
    honest = Honest(Keys())
    ends = {}
    for name in ("B", "C"):
        assert honest._commit("A", [("member.add", "A", {
            "user_id": IDS[name], "signing_pk": honest.current(name).pk,
            "encryption_pk": honest.current(name).enc, "role": "member"})])
    ends["A"] = len(honest.records)
    for old, new in (("A", "B"), ("B", "C")):
        assert honest._commit(old, [("member.role", old, {"user_id": IDS[new], "role": "admin"}),
                                    ("member.role", old, {"user_id": IDS[old], "role": "member"})])
        ends[new] = len(honest.records)
    storage = copy.deepcopy(honest.snapshots[-1][1])
    storage["team_log"], storage["vault_team_log_copy"] = [], []
    storage["users"] = [row for row in storage["users"] if row["id"] != IDS["A"]]
    REFUSED.clear()
    return honest, ends, storage


def _admin_here(storage, name) -> None:
    for row in storage["users"]:
        row["is_admin"] = int(row["id"] == IDS[name])


def _is_admin(db) -> set[str]:
    return {row["id"] for row in db._storage["users"] if row["is_admin"]}


def test_the_admin_the_log_ends_with_puts_it_back(history):
    honest, _ends, storage = history
    _admin_here(storage, "C")
    db = _db(storage)
    assert restore(db, honest.records, IDS["C"]), REFUSED
    assert len(db._storage["team_log"]) == len(honest.records) and _is_admin(db) == {IDS["C"]}


@pytest.mark.parametrize("case", ["not the last admin", "a member", "not admin here", "before the role came",
                                  "not on its keys", "one record forged"])
def test_nobody_else_and_nothing_else_does(history, case):
    honest, ends, storage = history
    records, uploader = list(honest.records), "C"
    _admin_here(storage, "C")
    if case == "not the last admin":
        uploader = "B"
        _admin_here(storage, "B")
    if case == "a member":
        uploader = "B"
    if case == "not admin here":
        _admin_here(storage, "B")
    if case == "before the role came":
        records = records[:ends["A"]]
    if case == "one record forged":
        records[1] = {**records[1], "sig": records[2]["sig"]}
    db = _db(storage)
    if case == "not on its keys":
        _set_keys(db, IDS["C"], honest.keys.new())
    assert not restore(db, records, IDS[uploader])
    assert db._storage["team_log"] == [] and _is_admin(db) == _is_admin(_db(storage))


def test_a_former_admins_older_log_gives_way_to_the_rest_of_it(history):
    """B reseeds from a log that ends while B led (a stale device, or on
    purpose): a prefix. C's device puts back the rest and leads."""
    honest, ends, storage = history
    _admin_here(storage, "B")
    db = _db(storage)
    assert restore(db, honest.records[:ends["B"]], IDS["B"]), REFUSED
    assert _is_admin(db) == {IDS["B"]}
    assert restore(db, honest.records[ends["B"]:], IDS["C"]), REFUSED
    assert _is_admin(db) == {IDS["C"]}


def test_a_rotation_the_account_lacks_comes_with_the_log(history):
    """C's account is from before C's own rotation: the log links the two."""
    honest, _ends, storage = history
    new = honest.keys.new()
    assert honest._commit("C", [_rotation(honest.state, "C", new)], rotate=new)
    _admin_here(storage, "C")
    db = _db(storage)
    assert restore(db, honest.records, IDS["C"]), REFUSED


def test_how_long_an_upload_may_be(history, monkeypatch):
    from server.app import team_log

    honest, ends, storage = history
    _admin_here(storage, "C")
    monkeypatch.setattr(team_log, "MAX_RECORDS_PER_APPEND", 1)
    monkeypatch.setattr(team_log, "MAX_RECORDS_PER_WHOLE_RESTORE", len(honest.records) - 1)
    assert not restore(_db(storage), honest.records, IDS["C"])
    monkeypatch.setattr(team_log, "MAX_RECORDS_PER_WHOLE_RESTORE", len(honest.records))
    db = _db(storage)
    assert restore(db, honest.records, IDS["C"]), REFUSED
    db._storage["team_log"][:] = sorted(db._storage["team_log"], key=lambda row: row["seq"])[:ends["B"]]
    assert not restore(db, honest.records[ends["B"]:], IDS["B"])  # onto a stored log: an append's limit
    assert "too many team log records" in str(REFUSED[-1])
    assert not restore(_db(storage), honest.records, IDS["B"])  # a member's: refused before it is replayed
    assert "too many team log records" in str(REFUSED[-1])


def _team_without_its_founder(data) -> tuple:
    """Any history, then a server with neither the log nor A's account; the
    admin of the log, when it is not A, is the one here."""
    honest = Honest(Keys())
    for _ in range(data.draw(st.integers(2, 8), label="honest steps")):
        honest.step(data)
    storage = copy.deepcopy(honest.snapshots[-1][1])
    storage["team_log"], storage["vault_team_log_copy"] = [], []
    storage["users"] = [row for row in storage["users"] if row["id"] != IDS["A"]]
    return honest, storage


PROPERTY = settings(max_examples=400, deadline=None, derandomize=True, print_blob=True,
                    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much])


@PROPERTY
@given(data=st.data())
def test_property_the_admin_puts_back_any_history(data):
    honest, storage = _team_without_its_founder(data)
    if honest.admin() == "A":
        return
    REFUSED.clear()
    assert restore(_db(storage), honest.records, IDS[honest.admin()]), REFUSED


@PROPERTY
@given(data=st.data())
def test_property_no_restore_takes_more_than_the_main_path(data):
    honest, storage = _team_without_its_founder(data)
    me = data.draw(st.sampled_from(("B", "C")), label="uploader")
    _admin_here(storage, data.draw(st.sampled_from(("B", "C")), label="admin here"))
    if not _active(_db(storage), IDS[me]):
        return
    upto = data.draw(st.integers(0, len(honest.records)), label="honest records uploaded")
    forger = Forger(honest, me, teamlog.replay(honest.records[:upto]) if upto else teamlog.TeamState())
    if upto == 0:
        forger.genesis(data)
    for _ in range(data.draw(st.integers(0, 6), label="forged attempts")):
        forger.step(data)
    upload = honest.records[:upto] + forger.records
    db = _db(storage)
    if not upload or not restore(db, upload, IDS[me]):
        return
    end = teamlog.replay(upload)
    assert _admin_here_of(storage) == me and teamlog.is_admin(end, IDS[me])
    why = NormalPath(storage, me, None, forger.held).takes(honest.records, upload)
    assert not why, f"{why}; honest {upto}, forged {forger.labels}"


def _admin_here_of(storage) -> str:
    return next(name for name, uid in IDS.items() if uid in _is_admin(_db(storage)))
