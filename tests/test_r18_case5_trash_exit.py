"""Review f474fc4 R18-H3, deep case 5 (#512): what the re-key put in the
trash has a way out.

m6's re-key batch carried copies another device's delete had left live below
a deleted folder; rekey_trash put them in the trash on the key they had
before the re-key. The admin account must still open them there on every
device, a device connected afterwards included, restore them, and have the
restored copies read live everywhere after the next syncs.
"""

from __future__ import annotations

import json
from pathlib import Path

import tests.test_sync_state_machine as smm
from sezam.vault import rekey_trash, trash
from tests.property_seeds import _ProgramData
from tests.test_sync_state_machine import SecondAdminMachine, loopback_server, snapshot  # noqa: F401

PROGRAM = "SecondAdminMachine-r18-5-new-admin-revive-crypto-error"


def _readable(snap, device, ids, m):
    for obj in ids:
        state = snap.get(obj)
        assert state is not None and not state[1].startswith("<unreadable"), (
            f"{device}: trashed {obj} is {state!r}\n" + m._trace())


def _readable_live(m, device, ids):
    snap = snapshot(m.devices[device].vault)
    for obj in ids:
        state = snap.get(obj)
        assert state is not None and state[0] and not state[1].startswith("<unreadable"), (
            f"{device}: restored {obj} is {state!r}\n" + m._trace())


def test_case5_trash_opens_and_restores_on_every_admin_device(loopback_server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(smm, "coverage_event", lambda _name: None)
    trashed: list[str] = []
    subtree = rekey_trash._subtree
    monkeypatch.setattr(rekey_trash, "_subtree", lambda db, refused: [
        row for row in subtree(db, refused) if not trashed.append(row[0])])
    program = json.loads(Path(smm.__file__).with_name("property_programs.json").read_text())[PROGRAM]
    program = {**program, "name": PROGRAM}
    SecondAdminMachine.server = loopback_server
    m = SecondAdminMachine()
    try:
        state = SecondAdminMachine.setup_state()
        rules = {r.function.__name__: r for r in state.rules}
        for number, step in enumerate(program["steps"], 1):
            rule = rules[step["rule"]]
            args = dict(step["args"])
            if "data" in rule.arguments:
                args["data"] = _ProgramData(program, number, step["draws"])
            rule.function(m, **args)
        assert trashed, "the replay no longer reaches rekey_trash\n" + m._trace()
        m._settle(lambda _obj: "server")
        for device in sorted(m.devices):
            _readable(snapshot(m.devices[device].vault), device, trashed, m)
        fresh = m._new_vault(m.tmp / "fresh-trash")
        try:
            _readable(snapshot(fresh), "a device connected now", trashed, m)
        finally:
            fresh.lock()

        vault = m.devices["A"].vault
        listed = {item["id"]: item for item in trash.list_trash(vault)}
        top = [obj for obj in trashed if obj in listed]
        assert top, f"A's trash does not list {trashed}: {sorted(listed)}\n" + m._trace()
        for obj in top:
            item = listed[obj]
            restore = trash.restore_node if item["type"] == "folder" else trash.restore_entry
            m._local("A", f"restore {item['type']} {obj}", lambda v, o=obj, r=restore: r(v, o))
        m._settle(lambda _obj: "server")
        for device in sorted(m.devices):
            _readable_live(m, device, top)
            assert not m.devices[device].client.get_pull_conflicts(), m._trace()
        # The teardown's new device must see the restored copies live too.
    finally:
        m.teardown()
