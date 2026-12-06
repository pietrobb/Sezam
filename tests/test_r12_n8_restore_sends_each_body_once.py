"""R12-N8 (review 12 of d70aba5): putting back a lost team log held the push
lock about 5x longer than before P2-1c (19 s instead of 4 s per 1000 records).

P2-1c moved the INV-2 key rule into the core. ``_refuse_restored_keys``
asks it once per member the upload names, and each question carried every
body of the upload, under the lock and once more before it: a log of N
records naming M members serialized and parsed M x N bodies. The core's
rule reads only the records about that member (core/src/server.rs
own_rotations skips the rest), so each body has to go to the core once.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from server.app import team_log

RECORDS = 1000


def _upload(n: int) -> tuple[list[dict], list[dict]]:
    """A member.add for each of n members, then member.keys of each."""
    bodies, steps = [], []
    half = n // 2
    for i in range(half):
        bodies.append({"type": "member.add", "author": "admin", "data": {
            "user_id": f"m{i}", "signing_pk": f"{i:064x}", "encryption_pk": f"{i + 1:064x}"}})
        steps.append({"admin": False})
    for i in range(n - half):
        bodies.append({"type": "member.keys", "author": f"m{i}", "data": {
            "user_id": f"m{i}", "signing_pk": f"{i + 2:064x}", "encryption_pk": f"{i + 3:064x}"}})
        steps.append({"admin": False})
    return bodies, steps


def test_a_restore_of_1000_records_sends_each_body_to_the_core_once(monkeypatch):
    bodies, steps = _upload(RECORDS)
    members = team_log._named_members(bodies)
    sent: list[int] = []

    def core_rule(op, **arguments):
        assert op == "server_restored_keys_refusal"
        sent.append(len(arguments["bodies"]))
        return None

    async def user_row(cur, member_id, *, lock=True):
        return ("active", 0, b"\x01" * 32, b"\x02" * 32)

    monkeypatch.setattr(team_log, "core_rule", core_rule)
    monkeypatch.setattr(team_log, "_user_row", user_row)
    current = SimpleNamespace(members={
        m: SimpleNamespace(signing_pk="aa", encryption_pk="bb", active=True) for m in members})
    before = SimpleNamespace(members={})

    asyncio.run(team_log._refuse_restored_keys(
        None, before, bodies, steps, current, uploader_team_admin=True, lock=True))

    assert len(sent) == len(members)
    assert sum(sent) <= RECORDS, f"{sum(sent)} bodies sent to the core for {RECORDS} records"


def test_the_core_gets_only_the_member_s_records_and_their_steps(monkeypatch):
    bodies = [
        {"type": "member.add", "author": "a", "data": {"user_id": "x", "signing_pk": "1", "encryption_pk": "2"}},
        {"type": "member.add", "author": "a", "data": {"user_id": "y", "signing_pk": "3", "encryption_pk": "4"}},
        {"type": "member.role", "author": "a", "data": {"user_id": "x", "role": "admin"}},
        {"type": "folder.key", "author": "a", "data": {"folder": "f"}},
    ]
    steps = [{"admin": False}, {"admin": False}, {"admin": True}, {"admin": False}]
    seen = {}

    def core_rule(op, **arguments):
        seen.update(arguments)
        return None

    monkeypatch.setattr(team_log, "core_rule", core_rule)
    current = SimpleNamespace(members={"x": SimpleNamespace(signing_pk="1", encryption_pk="2", active=True)})
    team_log.restored_keys_refusal("x", SimpleNamespace(members={}), bodies, steps, None, current,
                                   locked=True, uploader_team_admin=False)
    assert seen["bodies"] == [bodies[0], bodies[2]]
    assert seen["step_admin"] == [False, True]
