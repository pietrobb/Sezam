"""Numbers are times: the server's half (SPEC G6, tests/model/RULES.md).

Of two copies of one row the higher number is the newer one, and so it is with
two login records of one person. The server says its time on every answer, the
core makes a number of it (core/src/number.rs), and the server takes no number
above 2,000,000,000 except one more than its last. So a clock that was wrong
for an hour blocks nobody, and nobody can push a thing to where nothing follows.
"""

from __future__ import annotations

import base64
import copy
import hashlib

import pytest

from sezam.vault import sync_core
from tests.test_review2_rotation_server import _auth, _dek, _keypair, _rotation, _seeded
from tests.test_review8_member_push_h7 import ALICE, _folders, _push
from tests.test_server_spec import (  # noqa: F401  (fixtures)
    _create_regular_user,
    _sign_sync_object,
    app_client,
    mock_db,
)

HIGHEST = 2_000_000_000
LAST_OF_32_BITS = 2**31 - 1
NOW = 31_000_000  # the end of 2026
IN_2090 = 2_019_686_400  # 1 January 2090
ITEM = "ALICEENTRY000000000000000A"
PROOF = b"p" * 32
OTHER = "ALICEENTRY000000000000000B"


def _hash(text: bytes) -> str:
    return hashlib.sha256(text).hexdigest()


def _item(sk, item: str, parent: str, number: int, text: bytes, base=None, deleted=0) -> dict:
    obj = {
        "id": item, "object_type": "entry", "payload": base64.b64encode(text).decode(),
        "parent_ref": parent, "version": number, "is_deleted": deleted,
        "payload_hash": _hash(text), "write_policy": "owner_only",
        "signature": _sign_sync_object(sk, item, "entry", parent, None, deleted, number, _hash(text)),
    }
    if base is not None:
        obj["base_version"], obj["base_payload_hash"] = base
    return obj


def _row(mock_db, item: str) -> dict:  # noqa: F811
    return next(o for o in mock_db._storage["vault_objects"] if o["id"] == item)


@pytest.fixture
def alice(mock_db):  # noqa: F811
    sk, _ = _create_regular_user(mock_db._storage, ALICE, "alice")
    return sk, _folders(mock_db._storage)


@pytest.fixture
def clock_says(monkeypatch):
    """Set the server's clock (server/app/clock.py)."""
    from server.app import clock

    return lambda seconds: monkeypatch.setattr(clock, "now_s", lambda: seconds)


# ── The limit ──


@pytest.mark.asyncio
async def test_a_row_is_never_numbered_to_where_nothing_follows(app_client, mock_db, alice):  # noqa: F811
    sk, folder = alice

    async def push(number, text, base=None):
        reply = (await _push(app_client, [_item(sk, ITEM, folder, number, text, base)])).json()
        assert len(reply["accepted"]) + len(reply["conflicts"]) == 1, reply
        return reply["conflicts"][0] if reply["conflicts"] else None

    # New, and as a change: refused with a reason a person can read.
    for number in (HIGHEST + 1, LAST_OF_32_BITS):
        assert (await push(number, b"new"))["code"] == "number_too_high"
        assert all(o["id"] != ITEM for o in mock_db._storage["vault_objects"])
    assert await push(NOW, b"one") is None
    refused = await push(LAST_OF_32_BITS, b"two", (NOW, _hash(b"one")))
    assert refused["code"] == "number_too_high"
    assert "ynchronise and try again" in refused["error"] and refused["server_version"] is None
    assert (_row(mock_db, ITEM)["version"], _row(mock_db, ITEM)["payload_hash"]) == (NOW, _hash(b"one"))

    # The highest one is taken, and after it one more each time.
    base = (NOW, _hash(b"one"))
    for number in (HIGHEST, HIGHEST + 1, HIGHEST + 2):
        assert (await push(number + 1, b"too far", base))["code"] == "number_too_high"
        text = b"text %d" % number
        assert await push(number, text, base) is None
        base = (number, _hash(text))
    # Which text a change was made from is asked first: it is an ordinary conflict.
    late = await push(LAST_OF_32_BITS, b"late", (NOW, _hash(b"one")))
    assert (late["error"], late["server_version"]) == ("conflict", HIGHEST + 2)


@pytest.mark.asyncio
async def test_a_login_record_is_never_numbered_to_where_nothing_follows(app_client, mock_db):  # noqa: F811
    sk, token = await _seeded(app_client, mock_db)

    def stored():
        return (bytes(mock_db._storage["users"][0]["encrypted_keypair"]), mock_db._storage["sync_state"][0]["key_epoch"])

    async def new_password(number: int, seal: int):
        rotation = await _rotation(app_client, sk, _keypair(), PROOF)
        if stored()[1]:
            rotation["current_auth_proof"] = PROOF.hex()
        return await app_client.post("/api/sync", json={
            "objects": [_dek(sk, seal, b"own key under password %d" % seal)], "atomic_batch": True,
            "key_epoch": number, "key_rotation": rotation,
        }, headers=_auth(token))

    before = stored()
    assert before[1] == 0
    refused = await new_password(LAST_OF_32_BITS, 2)
    assert refused.status_code == 409 and refused.json()["code"] == "number_too_high", refused.text
    assert "ynchronise and try again" in refused.json()["detail"]
    assert stored() == before

    for seal, number in enumerate((NOW, HIGHEST, HIGHEST + 1, HIGHEST + 2), 2):
        taken = await new_password(number, seal)
        assert taken.status_code == 200, taken.text
        token = taken.json()["token"]
        assert stored()[1] == number


@pytest.mark.asyncio
async def test_a_collected_item_comes_back_above_the_number_it_had(app_client, mock_db, alice):  # noqa: F811
    """A database an older server cleared keeps the number of what it cleared."""
    sk, folder = alice
    mock_db._storage.setdefault("collected_objects", []).append(
        {"id": ITEM, "version": HIGHEST, "payload_hash": _hash(b"gone"), "collected_at": 1})
    base = (HIGHEST, _hash(b"gone"))
    too_far = (await _push(app_client, [_item(sk, ITEM, folder, HIGHEST + 2, b"back", base)])).json()
    assert too_far["conflicts"][0]["code"] == "number_too_high", too_far
    # Refused, it is still remembered: the next one is judged as this one was.
    assert [c["id"] for c in mock_db._storage["collected_objects"]] == [ITEM]
    back = (await _push(app_client, [_item(sk, ITEM, folder, HIGHEST + 1, b"back", base)])).json()
    assert back["accepted"], back
    assert not mock_db._storage["collected_objects"]


# ── The time ──


@pytest.mark.asyncio
async def test_every_answer_says_the_servers_time(app_client, mock_db, clock_says):  # noqa: F811
    clock_says(NOW)
    for method, path, status in (
        ("GET", "/health", 200), ("GET", "/", 200), ("GET", "/api/sync", 422), ("GET", "/nothing", 404),
        ("POST", "/api/auth/recover", 422), ("GET", "/api/meta", 200),
    ):
        answer = await app_client.request(method, path)
        assert answer.status_code == status, (path, answer.text)
        assert answer.headers["Sezam-Time"] == str(NOW), path


def test_the_servers_time_is_seconds_since_2026(monkeypatch, real_clock):
    from server.app import clock

    for unix, said in ((1_767_225_600, 0), (1_767_225_661.9, 61), (0, 0), (IN_2090 + 1_767_225_600, IN_2090)):
        monkeypatch.setattr(clock.time, "time", lambda unix=unix: unix)
        assert clock.now_s() == said


def test_the_clock_stands_in_a_test_that_does_not_ask_for_it():
    """tests/conftest.py: so every number the other tests count is one more."""
    from server.app import clock

    assert clock.now_s() == 0


# ── A clock that was wrong, and a server that was put back ──


class _Device:
    """What a program does with a number: it asks the core, and keeps the
    highest one it ever sent and the time the server said last."""

    def __init__(self, client, sk, item: str, folder: str):
        self.client, self.sk, self.item, self.folder = client, sk, item, folder
        self.base, self.highest, self.now = (0, None), 0, None

    async def send(self, text: bytes, deleted: int = 0) -> int:
        number = sync_core.call("next_number", base=self.base[0], highest=self.highest, now=self.now)
        obj = _item(self.sk, self.item, self.folder, number, text, self.base if self.base[0] else None, deleted)
        answer = await _push(self.client, [obj])
        self.now, self.highest = int(answer.headers["Sezam-Time"]), number
        assert [a["id"] for a in answer.json()["accepted"]] == [self.item], (number, answer.text)
        self.base = (number, obj["payload_hash"])
        return number

    def pull(self, mock_db) -> None:  # noqa: F811
        row = _row(mock_db, self.item)
        self.base = (row["version"], row["payload_hash"])


@pytest.mark.asyncio
async def test_a_clock_that_was_wrong_and_a_restore_block_nobody(app_client, mock_db, alice, clock_says):  # noqa: F811
    sk, folder = alice
    clock_says(NOW)
    laptop, phone = _Device(app_client, sk, ITEM, folder), _Device(app_client, sk, OTHER, folder)
    for device in (laptop, phone):
        await device.send(b"first")
        assert await device.send(b"second") == NOW
    backup = copy.deepcopy(mock_db._storage["vault_objects"])

    # An hour in 2090: the first answer says the time, the next edits get it.
    clock_says(IN_2090)
    for device in (laptop, phone):
        assert await device.send(b"the clock jumps") == NOW + 1
        assert await device.send(b"in 2090") == 1_900_000_000
        assert await device.send(b"in 2090, again") == 1_900_000_001
    # The clock is right again: later changes still fit, and are still newer.
    clock_says(NOW + 3600)
    assert await laptop.send(b"right again") == 1_900_000_002

    # The server is put back to before that hour; both devices send again,
    # above all they ever sent, and a mark is only one more number.
    mock_db._storage["vault_objects"][:] = backup
    for device, at_least in ((laptop, 1_900_000_003), (phone, 1_900_000_002)):
        device.pull(mock_db)
        assert device.base[0] == NOW
        assert await device.send(b"sent again") == at_least
        assert await device.send(b"and an edit") == at_least + 1
        assert await device.send(b"and gone", deleted=1) == at_least + 2


@pytest.mark.asyncio
async def test_a_row_somebody_pushed_to_the_highest_number(app_client, mock_db, alice, clock_says):  # noqa: F811
    sk, folder = alice
    clock_says(NOW)
    laptop = _Device(app_client, sk, ITEM, folder)
    await laptop.send(b"first")
    backup = copy.deepcopy(mock_db._storage["vault_objects"])
    pushed = _item(sk, ITEM, folder, HIGHEST, b"pushed", laptop.base)
    assert (await _push(app_client, [pushed])).json()["accepted"]
    laptop.pull(mock_db)
    assert [await laptop.send(b"edit %d" % i) for i in range(3)] == [HIGHEST + 1, HIGHEST + 2, HIGHEST + 3]
    # Put back to before: the time is of no use above what was sent, one more is.
    mock_db._storage["vault_objects"][:] = backup
    laptop.pull(mock_db)
    number = laptop.base[0]
    assert await laptop.send(b"after the restore") == number + 1
