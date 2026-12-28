"""A password changed since the backup stays changed after the restore
(server/app/team_changes.py ``put_back``).

People change a password because somebody else has it. Until now a restore of an
older database made the old one good again and the new one useless. The file
beside the backups holds each login whole: the keypair and every own key, as
the password seals them. The last one goes back into an older database, whoever
put that there, or nothing of it does: a half would close folders for good.

The real API and ``Database`` on tests/schema_double.py; on a real MariaDB with
a real server and desktop in tests/test_s2_login_records_mariadb.py.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
import threading
import time

import pytest
import pytest_asyncio

pytest.importorskip("aiomysql")

from server.app import backup, dependencies, team_changes, team_log  # noqa: E402
from server.app.auth import create_jwt  # noqa: E402
from tests.test_review2_rotation_server import _rotation  # noqa: E402
from tests.test_s1_whole_database import running  # noqa: E402,F401
from tests.test_s2_backup import _change, _data, _files, _restore, command, keeper  # noqa: E402,F401
from tests.test_server_spec import app_client, mock_db  # noqa: E402,F401  (fixtures)
from tests.test_team_log_server import ADMIN, BOB, CAROL, FOLDER, K1, K3, _auth  # noqa: E402
from tests.test_team_log_server_push import _obj, _push  # noqa: E402

OLD, NEW, NEWER = "the leaked one", "the new one", "a third one"
PRIVATE, LATER = K3, "01JD0000000000000000000009"  # ADMIN's own folders; K1 is the shared one's


def _keypair(password: str) -> bytes:
    return bytes((1, 1, 7)) + hashlib.sha256(password.encode()).digest() * 5


def _proof(password: str) -> bytes:
    return hashlib.sha256(b"proof of " + password.encode()).digest()


def _user(maria, who=ADMIN) -> dict:
    return next(u for u in maria.storage["users"] if u["id"] == who)


def _keys(maria, who=ADMIN) -> list[dict]:
    return [o for o in maria.storage["vault_objects"]
            if o["owner_id"] == who and o["object_type"] == "dek" and not o["is_deleted"]]


def _sealed(password: str, key: str) -> bytes:
    return f"{key} sealed with {password}".encode()


async def _set_password(server, password: str, left: tuple = (), who: str = ADMIN, named: tuple = ()) -> None:
    """A password change as a device of ``who`` sends it: the keypair and every
    own key, sealed again. Those it cannot open: an older program sends them as
    they are (``left``), step 3.1 only names them (``named``)."""
    epoch = next((s["key_epoch"] for s in server.maria.storage["sync_state"] if s["user_id"] == who), 0)
    sk, before = server.team.sk[who], server.passwords.get(who)
    resp = await server.client.post("/api/sync", json={
        "objects": [_obj(sk, key["id"], "dek", bytes(key["payload"]) if key["id"] in left else
                         _sealed(password, key["id"]), parent=key["parent_ref"],
                         version=key["version"] + (key["id"] not in left))
                    for key in _keys(server.maria, who) if key["id"] not in named],
        "atomic_batch": True, "key_epoch": epoch + 1,
        "key_rotation": {**await _rotation(server.client, sk, _keypair(password), _proof(password),
                                           _user(server.maria, who)["username"]), "unopened_deks": list(named),
                         **({"current_auth_proof": _proof(before).hex()} if before else {})},
    }, headers=_auth(server.team.token[who]))
    assert resp.status_code == 200, resp.text
    server.passwords[who], server.team.token[who] = password, resp.json()["token"]


async def _is(server, password: str, *not_these: str, who: str = ADMIN) -> None:
    """``password`` opens the account on a new device, and all of its keys; the others open nothing."""
    maria = server.maria
    for tried in (*not_these, password):
        _user(maria, who)["recovery_attempts"] = 0
        maria.storage["recovery_name_limits"] = []
        resp = await server.client.post("/api/auth/recover", json={
            "username": _user(maria, who)["username"], "auth_proof": _proof(tried).hex()})
        assert (resp.status_code == 200) == (tried == password), (tried, resp.text)
    assert resp.json()["encrypted_keypair"] == _keypair(password).hex()
    keys = _keys(maria, who)
    assert {bytes(key["payload"]) for key in keys} == {_sealed(password, key["id"]) for key in keys}


def _logins(maria, who=ADMIN) -> list[dict]:
    return [entry for _, entry in team_changes.entries(maria.backups) if entry.get("account") == who]


def _rewrite(maria, change) -> None:
    """The file, its lines changed by hand; a checksum is made for each again."""
    lines = []
    for sentence, entry in team_changes.entries(maria.backups):
        if "account" in entry:
            entry = change(entry)
            if "sum" in entry:
                entry["sum"] = team_changes._sum(entry)
        lines.append(f"{sentence}  {json.dumps(entry)}\n")
    (maria.backups / team_changes.FILE).write_text("".join(lines))


@pytest_asyncio.fixture
async def server(running, keeper):  # noqa: F811
    """ADMIN's password is OLD, with the key of a shared folder and one of his
    own; ``server.backup`` is of then. The background task has looked."""
    running.passwords = {}
    resp = await _push(running.client, running.team, ADMIN, [
        _obj(running.team.sk[ADMIN], PRIVATE, "dek", b"sealed before there was a password")])
    assert resp.status_code == 200, resp.text
    dependencies.get_db().keeper = running.keeper = keeper
    await _set_password(running, OLD)
    await keeper.look()
    running.backup, = _files(running.maria)
    running.image, running.then = copy.deepcopy(dict(running.maria.storage)), _data(running.maria)
    return running


def _swap_the_disk(server) -> None:
    server.maria.storage.clear()
    server.maria.storage.update(copy.deepcopy(server.image))


async def _start(server) -> None:
    (await server.start()).keeper = server.keeper


async def _put_the_image_back(server) -> None:
    """The disk of the database, of the time of the backup, and a start."""
    _swap_the_disk(server)
    await _start(server)


async def _by_command(server, *old_password: str) -> list:
    said: list = []
    await _restore(server.maria, server.backup, said, **({"old_password": old_password} if old_password else {}))
    await _start(server)
    return said


# -- After the older database is back -----------------------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("back", (_by_command, _put_the_image_back))
async def test_the_new_password_stays_and_the_leaked_one_is_dead(server, back):
    maria = server.maria
    await _set_password(server, NEW)
    after, sessions = copy.deepcopy(_keys(maria)), dict(server.team.token)
    epoch = maria.storage["sync_state"][0]["key_epoch"]
    seq = server.image["commit_counter"][0]["next_seq"]
    said = await back(server)
    await _is(server, NEW, OLD)
    kept = [{name: part for name, part in key.items() if name not in ("commit_seq", "modified_at")} for key in after]
    assert [{name: key[name] for name in kept[0]} for key in _keys(maria)] == kept
    # Every device gets the keys with its next pull, and sees that the server went back.
    assert min(key["commit_seq"] for key in _keys(maria)) >= seq
    assert maria.storage["commit_log"][-1]["first_seq"] == seq
    assert maria.storage["commit_log"][-1]["last_seq"] == maria.storage["commit_counter"][0]["next_seq"] - 1
    assert next(s for s in maria.storage["sync_state"] if s["user_id"] == ADMIN)["key_epoch"] == epoch
    # The session of the old password is over, the one of the new password goes on.
    assert (await server.client.get("/api/sync", headers=_auth(sessions[ADMIN]))).status_code == 200
    assert _user(maria)["token_epoch"] == 2
    if said is not None:
        said = "\n".join(said)
        assert "changed their password after that backup" in said and "admin (" in said and "--old-password NAME" in said
        assert "does not know this any more" not in said
    # And once only: the next start finds nothing to do.
    again = copy.deepcopy(dict(maria.storage))
    await server.start()
    assert dict(maria.storage) == again


@pytest.mark.asyncio
async def test_the_last_of_several_passwords_is_the_one(server):
    await _set_password(server, NEW)
    middle = server.team.token[ADMIN]
    await _set_password(server, NEWER)
    await _put_the_image_back(server)  # one look, not one more with a start after it
    await _is(server, NEWER, OLD, NEW)
    assert (await server.client.get("/api/sync", headers=_auth(middle))).status_code == 401


@pytest.mark.asyncio
async def test_the_background_task_finds_an_older_database_under_a_running_server(server, caplog):
    """MariaDB alone was started again on an older disk, or the directory of the
    file was not there at the start."""
    await _set_password(server, NEW)
    _swap_the_disk(server)
    await _is(server, OLD, NEW)
    await server.keeper.look()
    await _is(server, NEW, OLD)
    assert _logins(server.maria)[-1]["login"] == _logins(server.maria)[1]["login"]
    assert "older than the password of admin (" in caplog.text


@pytest.mark.asyncio
async def test_nobody_changed_a_password_and_nothing_is_touched(server):
    await _change(server, "access.set", {"folder": FOLDER, "user_id": CAROL, "level": "write"})
    await server.keeper.look()
    await _by_command(server)
    assert _data(server.maria) == server.then


@pytest.mark.asyncio
async def test_a_password_that_came_back_with_the_database_is_the_last_one(server):
    """The newer one did not fit, the team went on with the old one: the order
    of the lines says so, not the number of the key change."""
    maria = server.maria
    await _set_password(server, NEW)
    _rewrite(maria, lambda entry: {**entry, "sum": ""} if entry["epoch"] == 2 else entry)
    path = maria.backups / team_changes.FILE
    path.write_text(path.read_text().replace(team_changes._sum(_logins(maria)[-1]), "damaged"))
    await _put_the_image_back(server)
    await _is(server, OLD, NEW)
    await server.keeper.look()
    assert [entry["epoch"] for entry in _logins(maria)] == [1, 2, 1]
    server.passwords[ADMIN] = OLD
    server.team.token[ADMIN] = (await _signed_in(server))
    await _set_password(server, NEWER)
    assert [entry["epoch"] for entry in _logins(maria)] == [1, 2, 1, 2]
    await _by_command(server)
    await _is(server, NEWER, OLD, NEW)


async def _signed_in(server) -> str:
    return create_jwt(dependencies.get_jwt_manager().signing_key, ADMIN, "admin", True, 3600,
                      token_epoch=_user(server.maria)["token_epoch"])


@pytest.mark.asyncio
async def test_the_number_of_the_key_change_never_repeats(server):
    """The database is of a time line that had counted further: a device that
    knows its number 7 with other keys would take the newer ones for its own."""
    maria = server.maria
    await _set_password(server, NEW)
    state = next(s for s in server.image["sync_state"] if s["user_id"] == ADMIN)
    state["key_epoch"] = 7
    await _put_the_image_back(server)
    await _is(server, NEW, OLD)
    assert next(s for s in maria.storage["sync_state"] if s["user_id"] == ADMIN)["key_epoch"] == 8


# -- Only as a whole, only the same person ------------------------------------

def _without_a_key(entry):
    return {**entry, "keys": [key for key in entry["keys"] if key["id"] != PRIVATE]}


def _an_older_key(entry):
    return {**entry, "keys": [{**key, "version": key["version"] - 1} for key in entry["keys"]]}


def _a_key_somebody_wrote(entry):
    return {**entry, "keys": [{**key, "payload": "AAAA", "payload_hash": hashlib.sha256(b"\0\0\0").hexdigest()}
                              for key in entry["keys"]]}


def _other_identity_keys(entry):
    return {**entry, "signing_pk": "ab" * 32}


def _another_encryption_key(entry):
    return {**entry, "encryption_pk": "ab" * 32}


def _no_password_yet(entry):
    return {**entry, "encrypted_keypair": None}


def _not_as_it_was_written(entry):
    return {**entry, "argon2_salt": "no hex"}


def _of_an_older_sezam(entry):
    return {name: entry[name] for name in ("at", "account", "name", "key", "epoch", "login")}


@pytest.mark.asyncio
@pytest.mark.parametrize("change", (
    _without_a_key, _an_older_key, _a_key_somebody_wrote, _other_identity_keys, _another_encryption_key,
    _no_password_yet, _not_as_it_was_written, _of_an_older_sezam))
async def test_a_login_that_does_not_fit_changes_nothing_and_is_named(server, change):
    await _set_password(server, NEW)
    _rewrite(server.maria, lambda entry: change(entry) if entry["epoch"] == 2 and entry["account"] == ADMIN else entry)
    said = "\n".join(await _by_command(server))
    assert _data(server.maria) == server.then
    await _is(server, OLD, NEW)
    assert "does not know this any more" in said and "has a new password or new keys" in said


@pytest.mark.asyncio
async def test_a_key_as_new_as_the_newer_one_is_not_given_up(server):
    """Two time lines after an earlier restore: the same number, not the same key."""
    await _set_password(server, NEW)
    sk = server.team.sk[ADMIN]

    def as_new_as_here(entry):
        return {**entry, "keys": [_obj(sk, key["id"], "dek", b"of the other time line", parent=key["parent_ref"],
                                       version=key["version"] - 1) for key in entry["keys"]]}

    _rewrite(server.maria, lambda entry: as_new_as_here(entry) if entry["epoch"] == 2 else entry)
    await _by_command(server)
    assert _data(server.maria) == server.then


@pytest.mark.asyncio
async def test_a_key_the_password_change_left_as_it_was_is_no_obstacle(server):
    """One this device never could open: it was sent as it is, and stays."""
    await _set_password(server, NEW, left=(PRIVATE,))
    await _put_the_image_back(server)
    assert {bytes(key["payload"]) for key in _keys(server.maria)} == {_sealed(NEW, K1), _sealed(OLD, PRIVATE)}
    assert _user(server.maria)["encrypted_keypair"] == _keypair(NEW)


@pytest.mark.asyncio
@pytest.mark.parametrize("damaged", (False, True))
async def test_a_key_no_password_opens_brings_the_leaked_one_not_back(server, damaged):
    """Step 3.1: a password change names such a key and leaves it. A damaged row
    is one: nobody's signature is on it any more. It is the same row in the
    older database, so it stays what it is there too."""
    if damaged:
        for storage in (server.maria.storage, server.image):
            row = next(o for o in storage["vault_objects"] if o["id"] == PRIVATE)
            row["payload"] = bytes(row["payload"][:-1]) + b"?"
    before = next(dict(key) for key in _keys(server.maria) if key["id"] == PRIVATE)
    await _set_password(server, NEW, named=(PRIVATE,))
    await _put_the_image_back(server)
    assert _user(server.maria)["encrypted_keypair"] == _keypair(NEW)
    keys = {key["id"]: key for key in _keys(server.maria)}
    assert keys.pop(PRIVATE) == before
    assert {bytes(key["payload"]) for key in keys.values()} == {_sealed(NEW, key) for key in keys} != set()


@pytest.mark.asyncio
async def test_the_last_one_that_fits_is_better_than_the_leaked_one(server):
    await _set_password(server, NEW)
    await _set_password(server, NEWER)
    _rewrite(server.maria, lambda entry: _other_identity_keys(entry) if entry["epoch"] == 3 else entry)
    said = "\n".join(await _by_command(server))
    await _is(server, NEW, OLD, NEWER)
    assert said.count("admin (") == 2  # he got one back, and a still newer one is lost


@pytest.mark.asyncio
async def test_a_key_the_older_database_lacks_does_not_come_alone(server):
    """Its folder is not there: a device brings both. The rest is taken."""
    resp = await server.client.post("/api/sync", headers=_auth(server.team.token[ADMIN]), json={
        "objects": [_obj(server.team.sk[ADMIN], LATER, "dek", _sealed(OLD, LATER))], "key_epoch": 1})
    assert resp.status_code == 200, resp.text
    await _set_password(server, NEW)
    assert len(_logins(server.maria)[-1]["keys"]) == 3
    await _by_command(server)
    await _is(server, NEW, OLD)
    assert {key["id"] for key in _keys(server.maria)} == {K1, PRIVATE}


# -- The file is damaged, old, or of somebody else ----------------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("cut", (1, 40, 900))
async def test_half_a_last_line_is_no_login(server, cut):
    await _set_password(server, NEW)
    await _set_password(server, NEWER)
    path = server.maria.backups / team_changes.FILE
    path.write_bytes(path.read_bytes()[:-1 - cut])
    await _put_the_image_back(server)
    await _is(server, NEW, OLD, NEWER)


@pytest.mark.asyncio
async def test_a_line_with_one_wrong_character_is_no_login(server):
    """What the server checks a password by cannot be checked itself: with it
    wrong, no password opens the account."""
    await _set_password(server, NEW)
    path, entry = server.maria.backups / team_changes.FILE, _logins(server.maria)[-1]
    proof = entry["auth_proof_hash"]
    path.write_text(path.read_text().replace(proof, ("1" if proof[0] == "0" else "0") + proof[1:]))
    await _by_command(server)
    await _is(server, OLD, NEW)


@pytest.mark.asyncio
async def test_a_file_that_is_older_than_the_database_changes_nothing(server):
    path = server.maria.backups / team_changes.FILE
    older = path.read_bytes()
    await _set_password(server, NEW)
    await _set_password(server, NEWER)
    path.write_bytes(older)
    await server.start()
    await _is(server, NEWER, OLD, NEW)
    # Nor one that lacks only the login here: nobody can say what came after it.
    await server.keeper.look()
    _rewrite(server.maria, lambda entry: {**entry, "login": "0" * 64} if entry["epoch"] == 1 else entry)
    said = "\n".join(await _by_command(server))
    await _is(server, OLD, NEW, NEWER)
    assert "has a new password" in said  # it is named, though


@pytest.mark.asyncio
async def test_the_file_of_another_server_or_of_people_who_are_gone_changes_nothing(server):
    await _set_password(server, NEW)
    _rewrite(server.maria, lambda entry: {**entry, "account": "01JX" + entry["account"][4:]})
    await _by_command(server)
    await _is(server, OLD, NEW)
    assert len(server.maria.storage["users"]) == 3


@pytest.mark.asyncio
@pytest.mark.parametrize("garbage", (
    b"\0" * 5000, b'x  {"at": 1, "account": "' + ADMIN.encode() + b'", "login": "l", "epoch": 9, "sum": 4}\n',
    b'y  {"at": ' + b"[" * 100_000 + b"\n", "ř  {}\n".encode("latin2")))
async def test_no_line_stops_a_start(server, garbage):
    with open(server.maria.backups / team_changes.FILE, "ab") as file:
        file.write(garbage)
    await server.start()
    await _is(server, OLD, NEW)


@pytest.mark.asyncio
async def test_a_file_that_cannot_be_read_stops_no_start_and_is_read_later(server, monkeypatch, caplog):
    await _set_password(server, NEW)
    with monkeypatch.context() as broken:
        def gone(_directory):
            raise OSError(5, "Input/output error")
        broken.setattr(team_changes, "entries", gone)
        await _put_the_image_back(server)
    assert "Input/output error" in caplog.text
    await _is(server, OLD, NEW)
    await server.keeper.look()
    await _is(server, NEW, OLD)


@pytest.mark.asyncio
async def test_an_error_in_the_middle_leaves_no_half_of_a_login(server):
    """The connection lives on, and the server with it: with the whole old login."""
    await _set_password(server, NEW)
    server.maria.dies_before = "UPDATE vault_objects SET payload"
    await _put_the_image_back(server)
    server.maria.dies_before = None
    await _is(server, OLD, NEW)
    await server.keeper.look()
    await _is(server, NEW, OLD)


@pytest.mark.asyncio
async def test_a_file_on_a_disk_that_hangs_stops_no_start(server, monkeypatch):
    from server.app import database
    back, entries = threading.Event(), team_changes.entries
    monkeypatch.setattr(database, "FILE_WAIT_S", 0.1)
    monkeypatch.setattr(team_changes, "entries", lambda directory: back.wait(20) and entries(directory))
    try:
        await asyncio.wait_for(_put_the_image_back(server), 5)
    finally:
        back.set()
    await _is(server, OLD, NEW)


# -- Into the file ------------------------------------------------------------

@pytest.mark.asyncio
async def test_the_login_is_in_the_file_before_the_change_is_answered(server):
    """No look of the background task is between them, and nobody else may read it."""
    await _set_password(server, NEW)
    last = _logins(server.maria)[-1]
    assert bytes.fromhex(last["encrypted_keypair"]) == _keypair(NEW)
    assert {key["id"] for key in last["keys"]} == {K1, PRIVATE}
    assert (server.maria.backups / team_changes.FILE).stat().st_mode & 0o777 == 0o600


@pytest.mark.asyncio
async def test_a_server_that_runs_writes_it_down_at_once(server):
    """``keep`` as app/main.py starts it; its next look is 15 seconds away."""
    task = asyncio.create_task(backup.keep(dependencies.get_db(), server.maria.config))
    await asyncio.sleep(0)
    assert dependencies.get_db().keeper is not server.keeper
    await _set_password(server, NEW)
    assert bytes.fromhex(_logins(server.maria)[-1]["encrypted_keypair"]) == _keypair(NEW)
    task.cancel()


@pytest.mark.asyncio
async def test_it_waits_for_another_that_writes_the_file_just_now(server):
    """Another worker, or the password change of somebody else a moment ago."""
    server.maria.locks[backup.LOCK] = "another"
    asyncio.get_running_loop().call_later(0.2, server.maria.locks.pop, backup.LOCK)
    await _set_password(server, NEW)
    assert bytes.fromhex(_logins(server.maria)[-1]["encrypted_keypair"]) == _keypair(NEW)


def _changed_by_hand(maria) -> None:
    """A whole password change of another device, in between."""
    _user(maria)["encrypted_keypair"] = _keypair(NEWER)
    for key in _keys(maria):
        key.update(payload=_sealed(NEWER, key["id"]), version=key["version"] + 1)


@pytest.mark.asyncio
async def test_a_line_is_never_of_two_passwords(server):
    await _set_password(server, NEW)
    (server.maria.backups / team_changes.FILE).unlink()
    server.maria.at["dek_scope FROM vault_objects"] = lambda: _changed_by_hand(server.maria)
    server.keeper.noted = None
    await server.keeper.look()
    first = _logins(server.maria)[0]
    assert bytes.fromhex(first["encrypted_keypair"]) == _keypair(NEW)
    assert {base64.b64decode(key["payload"]) for key in first["keys"]} == {_sealed(NEW, K1), _sealed(NEW, PRIVATE)}


@pytest.mark.asyncio
async def test_a_password_changed_while_the_file_is_looked_at_stays(server):
    await _set_password(server, NEW)
    _swap_the_disk(server)
    server.maria.at["SELECT next_seq FROM commit_counter WHERE id = 1 FOR UPDATE"] = (
        lambda: _changed_by_hand(server.maria))
    await _start(server)
    assert _user(server.maria)["encrypted_keypair"] == _keypair(NEWER)
    assert {bytes(key["payload"]) for key in _keys(server.maria)} == {_sealed(NEWER, K1), _sealed(NEWER, PRIVATE)}


@pytest.mark.asyncio
async def test_a_full_disk_does_not_stop_a_password_change(server, monkeypatch, caplog):
    append = team_changes.append

    def full(_directory, _lines):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(team_changes, "append", full)
    await _set_password(server, NEW)
    await _is(server, NEW, OLD)
    assert "No space left" in caplog.text
    # There is room again; a restore before the next look has it, too.
    monkeypatch.setattr(team_changes, "append", append)
    await _by_command(server)
    await _is(server, NEW, OLD)


@pytest.mark.asyncio
async def test_a_hanging_disk_stops_no_password_change_and_holds_one_thread(server, monkeypatch):
    back, entries, waiting = threading.Event(), team_changes.entries, []

    def hangs(directory):
        waiting.append(threading.get_ident())
        back.wait(20)
        return entries(directory)

    monkeypatch.setattr(backup, "NOTE_WAIT_S", 0.05)
    monkeypatch.setattr(team_changes, "entries", hangs)
    try:
        for password in (NEW, NEWER, NEW + "!", NEWER + "!"):
            await asyncio.wait_for(_set_password(server, password), 5)
        assert len(waiting) == 1
    finally:
        back.set()
    for _ in range(200):
        await asyncio.sleep(0.01)
        if len(_logins(server.maria)) > 1 and backup.LOCK not in server.maria.locks:
            break
    assert bytes.fromhex(_logins(server.maria)[-1]["encrypted_keypair"]) == _keypair(NEWER + "!")


@pytest.mark.asyncio
async def test_a_file_of_an_older_sezam_gets_the_whole_logins(server):
    """Its lines have no keys in them: the first look writes them."""
    maria = server.maria
    _rewrite(maria, _of_an_older_sezam)
    server.keeper.noted = None  # a new start
    await server.keeper.look()
    assert ["sum" in entry for entry in _logins(maria)] == [False, True]
    await _set_password(server, NEW)
    await _by_command(server)
    await _is(server, NEW, OLD)


@pytest.mark.asyncio
async def test_a_restore_right_after_an_image_does_not_take_the_image_for_the_last_word(server):
    """The operator put the disk of last week back, saw that it was the wrong
    one, and restored last night's backup without a start in between."""
    await _set_password(server, NEW)
    _swap_the_disk(server)
    await _by_command(server)
    await _is(server, NEW, OLD)


@pytest.mark.asyncio
async def test_a_damaged_database_is_not_written_down_before_a_restore(server, monkeypatch):
    maria = server.maria
    with monkeypatch.context() as broken:
        broken.setattr(team_changes, "append", lambda directory, lines: None)
        await _set_password(server, NEW)
    maria.lose_table("team_log")
    await _by_command(server)
    await _is(server, OLD, NEW)


@pytest.mark.asyncio
async def test_without_the_file_the_passwords_of_the_backup_hold(server):
    """Another machine, and only a backup was copied there."""
    await _set_password(server, NEW)
    await _by_command(server)
    (server.maria.backups / team_changes.FILE).unlink()
    await _by_command(server)
    await _is(server, OLD, NEW)
    await server.keeper.look()
    await server.start()
    await _is(server, OLD, NEW)


@pytest.mark.asyncio
async def test_an_image_from_before_the_file_began_is_not_the_newer_one(server):
    """Bob changed his leaked password, then Sezam was updated and the file
    began. The disk dies: the image of before all that, and right after it last
    night's backup. He has no own keys, so nothing else says what is newer."""
    maria = server.maria
    await _set_password(server, OLD, who=BOB)
    server.image = copy.deepcopy(dict(maria.storage))
    await _set_password(server, NEW, who=BOB)
    (maria.backups / team_changes.FILE).unlink()
    server.keeper.noted = None
    await server.keeper.look()
    await _back_up(server)
    _swap_the_disk(server)
    said = "\n".join(await _by_command(server))
    await _is(server, NEW, OLD, who=BOB)
    assert "changed their password after that backup" not in said


# -- Nobody knows the newer one -----------------------------------------------

async def _back_up(server) -> None:
    server.backup = (await backup._now(server.maria.config)).name


@pytest_asyncio.fixture
async def two(server):
    """Since the backup BOB's leaked password was changed, and ADMIN's to one that nobody knows."""
    await _set_password(server, OLD, who=BOB)
    _user(server.maria, CAROL)["encrypted_keypair"] = None  # she never came further than her invitation
    await server.keeper.look()
    await _back_up(server)
    await _set_password(server, NEW, who=BOB)
    await _set_password(server, NEW)
    return server


async def _one_has_the_old_and_the_other_the_new(two) -> None:
    await _is(two, OLD, NEW)
    await _is(two, NEW, OLD, who=BOB)


@pytest.mark.asyncio
async def test_the_way_out_for_one_brings_nobody_elses_leaked_password_back(two):
    said = "\n".join(await _by_command(two))
    assert "  admin (" in said and "  bob (" in said and "opens the vault again" not in said
    await _is(two, NEW, OLD)
    await _is(two, NEW, OLD, who=BOB)
    said = "\n".join(await _by_command(two, "admin"))
    assert "  admin (" not in said and "  bob (" in said and "opens the vault again of: admin." in said
    await _one_has_the_old_and_the_other_the_new(two)
    # It stays so: the next looks and starts, and the same backup once more.
    for _ in range(2):
        await two.keeper.look()
        await _start(two)
    await _one_has_the_old_and_the_other_the_new(two)
    await _by_command(two)
    await _one_has_the_old_and_the_other_the_new(two)
    # And his next one is the newest again.
    two.passwords[ADMIN], two.team.token[ADMIN] = OLD, await _signed_in(two)
    await _set_password(two, NEWER)
    await _by_command(two)
    await _is(two, NEWER, OLD, NEW)


@pytest.mark.asyncio
async def test_the_way_out_holds_when_the_database_of_before_was_there_for_a_moment(two):
    """The operator went back to it, saw that it was the wrong one, and restored the same backup again."""
    await _by_command(two, "admin")
    before, = _files(two.maria, "*-before-restore.sql.gz")
    await _restore(two.maria, before)
    assert _user(two.maria)["encrypted_keypair"] == _keypair(NEW)
    await _by_command(two)
    await _one_has_the_old_and_the_other_the_new(two)


@pytest.mark.asyncio
async def test_the_operators_command_takes_several_names_and_only_those_it_knows(two, command, capsys):  # noqa: F811
    then = _data(two.maria)
    for wrong in ("bobb", "carol"):
        assert await command("restore", two.backup, "--yes", "--old-password", "admin", "--old-password", wrong) == 1
        assert f"no password of {wrong}. Nothing was changed" in capsys.readouterr().err
        await _start(two)
        assert _data(two.maria) == then
    assert await command("restore", two.backup, "--yes", "--old-password", "bob", "--old-password", "admin") == 0
    await _start(two)
    await _is(two, OLD, NEW)
    await _is(two, OLD, NEW, who=BOB)


@pytest.mark.asyncio
async def test_the_way_out_for_one_loses_nobody_elses_when_the_others_cannot_be_put_back_yet(two, monkeypatch):
    """The next start puts them back: their old one must not stand last in the file."""
    with monkeypatch.context() as broken:
        async def fails(_conn, _lines):
            raise OSError(5, "Input/output error")
        broken.setattr(team_changes, "put_back", fails)
        await _restore(two.maria, two.backup, [], old_password=("admin",))
    await _is(two, OLD, NEW, who=BOB)
    await _start(two)
    await _one_has_the_old_and_the_other_the_new(two)


@pytest.mark.asyncio
async def test_a_full_disk_and_the_way_out_was_not_taken(two, monkeypatch):
    """Without its line the next start would give him the newer one again, and nobody would say so."""
    then = _data(two.maria)
    with monkeypatch.context() as broken:
        def full(_directory, _lines):
            raise OSError(28, "No space left on device")
        broken.setattr(team_changes, "append", full)
        with pytest.raises(backup.BackupError, match="No space left on device. The database of before is back"):
            await _by_command(two, "admin")
    await _start(two)
    assert _data(two.maria) == then


# -- What the operator is told ------------------------------------------------

@pytest.mark.asyncio
async def test_a_clock_set_back_hides_no_removal(server, monkeypatch):
    """By the time of its line the removal was before the backup."""
    real = time.time
    with monkeypatch.context() as wrong:
        wrong.setattr(team_log.time, "time", lambda: real() - 7 * 86_400)
        await _change(server, "member.remove", {"user_id": BOB})
        await server.keeper.look()
    said = "\n".join(await _by_command(server))
    assert "bob" in said and "removed, by admin" in said
