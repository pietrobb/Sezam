import sys, traceback
import pytest
from tests.test_sync_state_machine import TeamLogMachine, _Scripted, loopback_server  # noqa
import tests.test_sync_state_machine as smm

D = _Scripted

def _inv(m):
    for name in dir(type(m)):
        f = getattr(type(m), name)
        if getattr(f, "hypothesis_stateful_invariant", None) is not None or hasattr(f, "_hypothesis_internal_invariant"):
            pass

def run(machine, steps):
    for name, args in steps:
        try:
            getattr(machine, name)(*args)
            print("STEP ok", name, [getattr(a, 'answers', a) for a in args])
            if name != "teardown":
                for iname in dir(type(machine)):
                    f = getattr(type(machine), iname, None)
                    if callable(f) and getattr(f, "hypothesis_stateful_invariant", None) is not None:
                        pre = getattr(f, "hypothesis_stateful_precondition", None)
                        if pre is not None and not pre(machine):
                            continue
                        try:
                            f(machine)
                        except Exception as exc:
                            print("INV FAIL", iname, type(exc).__name__, str(exc)[:500])
                            return False
        except Exception as exc:
            print("STEP FAIL", name, type(exc).__name__, str(exc)[:600])
            return False
    return True

SC = {
 "rot_B_after_loss": lambda: [
    ("invite_member", (D(device="A"),)),
    ("pull", (D(device="B"), None)),
    ("operator_loses_the_log", (None, None, "restore")),
    ("rotate_identity", (D(device="B"), None)),
    ("pull", (D(device="A"), None)),
    ("push", (D(device="A"), None)),
 ],
 "rot_A_after_loss": lambda: [
    ("invite_member", (D(device="A"),)),
    ("pull", (D(device="B"), None)),
    ("operator_loses_the_log", (None, None, "restore")),
    ("rotate_identity", (D(device="A"), None)),
    ("pull", (D(device="B"), None)),
 ],
 "rot_B_then_loss": lambda: [
    ("invite_member", (D(device="A"),)),
    ("pull", (D(device="B"), None)),
    ("rotate_identity", (D(device="B"), None)),
    ("operator_loses_the_log", (None, None, "restore")),
    ("pull", (D(device="A"), None)),
 ],
 "stale_takeover": lambda: [
    ("invite_member", (D(device="A"),)),
    ("pull", (D(device="B"), None)),
    ("create_folder", (D(device="A", parent="ROOT"),)),
    ("rotate_identity", (D(device="B"), None)),
    ("push", (D(device="A"), None)),
    ("pull", (D(device="A"), None)),
 ],
}

@pytest.mark.parametrize("sc", sorted(SC))
def test_sc(loopback_server, monkeypatch, sc):
    monkeypatch.setattr(smm, "coverage_event", lambda _n: None)
    TeamLogMachine.server = loopback_server
    m = TeamLogMachine()
    try:
        steps = SC[sc]()
        members = None
        ok = run(m, steps)
        for u in m._member_desktops(active=False):
            run(m, [("member_sync", (D(member=u),))])
        run(m, [("settle", (D(**{"keep (n-th conflict)": ["local"]*8}),))])
        for u in m._member_desktops(active=False):
            run(m, [("member_sync", (D(member=u),))])
        print("\n".join(m.log[-25:]))
        run(m, [("teardown", ())])
    finally:
        pass

import itertools
VAR = list(itertools.product(["A", "B"], [None, "before", "after"], ["loss_first", "rot_first"], ["A", "B"]))

@pytest.mark.parametrize("rot,fail,order,restorer", VAR)
def test_var(loopback_server, monkeypatch, rot, fail, order, restorer):
    monkeypatch.setattr(smm, "coverage_event", lambda _n: None)
    TeamLogMachine.server = loopback_server
    m = TeamLogMachine()
    steps = [("invite_member", (D(device="A"),)), ("pull", (D(device="B"), None)),
             ("create_folder", (D(device=rot, parent="ROOT"),))]
    run(m, steps)
    for u in m._member_desktops(active=False):
        run(m, [("member_sync", (D(member=u),))])
    loss = ("operator_loses_the_log", (None, None, "restore"))
    rotation = ("rotate_identity", (D(device=rot), fail))
    run(m, [loss, rotation] if order == "loss_first" else [rotation, loss])
    run(m, [("pull", (D(device=restorer), None)), ("push", (D(device=restorer), None))])
    for u in m._member_desktops(active=False):
        run(m, [("member_sync", (D(member=u),))])
    run(m, [("settle", (D(**{"keep (n-th conflict)": ["local"]*8}),))])
    print("\n".join(m.log[-30:]))
    print("WAITING", m.waiting)
    assert run(m, [("teardown", ())])

@pytest.mark.parametrize("fail", [None, "after"])
def test_b_gone(loopback_server, monkeypatch, fail):
    monkeypatch.setattr(smm, "coverage_event", lambda _n: None)
    TeamLogMachine.server = loopback_server
    m = TeamLogMachine()
    run(m, [("invite_member", (D(device="A"),)), ("pull", (D(device="B"), None))])
    for u in m._member_desktops(active=False):
        run(m, [("member_sync", (D(member=u),))])
    run(m, [("rotate_identity", (D(device="B"), fail)), ("operator_loses_the_log", (None, None, "restore"))])
    for _ in range(2):
        run(m, [("pull", (D(device="A"), None)), ("push", (D(device="A"), None))])
        for u in m._member_desktops(active=False):
            run(m, [("member_sync", (D(member=u),))])
    print("\n".join(m.log[-20:]))
    print("SERVERLOG", len(m._server_log()), "WAITING", m.waiting)
    A = m.devices["A"].vault.db
    print("A local log", len(A.fetchall("SELECT seq FROM team_log")))

@pytest.mark.parametrize("op,fail", list(itertools.product(["entry", "edit", "folder"], [None, "after"])))
def test_stale_takeover(loopback_server, monkeypatch, op, fail):
    monkeypatch.setattr(smm, "coverage_event", lambda _n: None)
    TeamLogMachine.server = loopback_server
    m = TeamLogMachine()
    run(m, [("invite_member", (D(device="A"),))])
    member = [u for u in m._active_members() if u != m._active_members()[0]][0]
    folder = m._folders("A")[0]
    run(m, [("grant", (D(device="A", member=member, folder=folder), "write"))])
    run(m, [("create_entry", (D(device="A", folder=folder),)), ("push", (D(device="A"), None)), ("pull", (D(device="B"), None))])
    for u in m._member_desktops(active=False):
        run(m, [("member_sync", (D(member=u),))])
    if op == "entry":
        run(m, [("create_entry", (D(device="A", folder=folder),))])
    elif op == "edit":
        run(m, [("edit_entry", (D(device="A", entry=m._entries("A")[0]),))])
    else:
        run(m, [("create_folder", (D(device="A", parent=folder),))])
    run(m, [("rotate_identity", (D(device="B"), fail)), ("push", (D(device="A"), None)), ("pull", (D(device="A"), None))])
    for _ in range(2):
        for u in m._member_desktops(active=False):
            run(m, [("member_sync", (D(member=u),))])
    run(m, [("settle", (D(**{"keep (n-th conflict)": ["local"]*8}),))])
    print("\n".join(m.log[-24:]))
    assert run(m, [("teardown", ())])

@pytest.mark.parametrize("rot", [False, True])
def test_grant_baseline(loopback_server, monkeypatch, rot):
    monkeypatch.setattr(smm, "coverage_event", lambda _n: None)
    TeamLogMachine.server = loopback_server
    m = TeamLogMachine()
    run(m, [("invite_member", (D(device="A"),))])
    member = [u for u in m._active_members() if u != m._active_members()[0]][0]
    folder = m._folders("A")[0]
    run(m, [("grant", (D(device="A", member=member, folder=folder), "write"))])
    run(m, [("push", (D(device="A"), None)), ("pull", (D(device="B"), None))])
    if rot:
        run(m, [("rotate_identity", (D(device="B"), None))])
    run(m, [("settle", (D(**{"keep (n-th conflict)": ["local"]*8}),))])
    live = [o for o in m.db._storage.get("sync_objects", [])] if hasattr(m.db, "_storage") else []
    print("ADMIN_PKS", len(m.admin_pks))
    assert run(m, [("teardown", ())])

VAR2 = list(itertools.product(["A", "B"], [None, "after"], ["A", "B"], [False, True]))

@pytest.mark.parametrize("rot,fail,restorer,edit", VAR2)
def test_full_restore(loopback_server, monkeypatch, rot, fail, restorer, edit):
    monkeypatch.setattr(smm, "coverage_event", lambda _n: None)
    TeamLogMachine.server = loopback_server
    m = TeamLogMachine()
    run(m, [("invite_member", (D(device="A"),)), ("pull", (D(device="B"), None))])
    member = [u for u in m._active_members() if u != m._active_members()[0]][0]
    folder = m._folders("A")[0]
    run(m, [("grant", (D(device="A", member=member, folder=folder), "write")), ("push", (D(device="A"), None)), ("pull", (D(device="B"), None))])
    for u in m._member_desktops(active=False):
        run(m, [("member_sync", (D(member=u),))])
    run(m, [("server_backup", ())])
    run(m, [("create_entry", (D(device="A", folder=folder),)), ("push", (D(device="A"), None))])
    for u in m._member_desktops(active=False):
        run(m, [("member_sync", (D(member=u),))])
    other = "B" if rot == "A" else "A"
    if edit:
        run(m, [("create_entry", (D(device=other, folder=folder),))])
    run(m, [("rotate_identity", (D(device=rot), fail)), ("server_restore", ())])
    run(m, [("pull", (D(device=restorer), None)), ("push", (D(device=restorer), None))])
    for u in m._member_desktops(active=False):
        run(m, [("member_sync", (D(member=u),))])
    run(m, [("settle", (D(**{"keep (n-th conflict)": ["local"]*8}),))])
    print("\n".join(m.log[-30:]))
    print("WAITING", m.waiting)
    assert run(m, [("teardown", ())])

def test_full_restore_retry(loopback_server, monkeypatch):
    monkeypatch.setattr(smm, "coverage_event", lambda _n: None)
    TeamLogMachine.server = loopback_server
    m = TeamLogMachine()
    run(m, [("invite_member", (D(device="A"),)), ("pull", (D(device="B"), None))])
    member = [u for u in m._active_members() if u != m._active_members()[0]][0]
    folder = m._folders("A")[0]
    run(m, [("grant", (D(device="A", member=member, folder=folder), "write")), ("push", (D(device="A"), None)), ("pull", (D(device="B"), None))])
    for u in m._member_desktops(active=False):
        run(m, [("member_sync", (D(member=u),))])
    run(m, [("server_backup", ())])
    run(m, [("create_entry", (D(device="A", folder=folder),)), ("push", (D(device="A"), None))])
    run(m, [("create_entry", (D(device="B", folder=folder),))])
    run(m, [("rotate_identity", (D(device="A"), None)), ("server_restore", ())])
    run(m, [("pull", (D(device="B"), None)), ("push", (D(device="B"), None))])
    ents = {d: m._entries(d) for d in "AB"}
    print("ENTRIES", ents)
    dev = m.devices["A"]
    for i in range(4):
        for name, fn in (("pull", dev.client.pull), ("push", dev.client.push), ("full", lambda: dev.client.full_resync(confirmed=True))):
            try:
                fn(); print("A", name, i, "ok")
            except Exception as exc:
                print("A", name, i, "RAISED", type(exc).__name__, str(exc)[:300])
            if name == "pull" and i == 0:
                # the machine's own takeover step
                try:
                    m._push("A", None)
                except Exception as exc:
                    print("A machine push RAISED", str(exc)[:300])
    print("\n".join(m.log[-12:]))
    objs = [o for o in m.db._storage.get("sync_objects", []) ]
    for _ in range(2):
        for u in m._member_desktops(active=False):
            run(m, [("member_sync", (D(member=u),))])
    run(m, [("settle", (D(**{"keep (n-th conflict)": ["local"]*8}),))])
    print("\n".join(m.log[-14:]))
    assert run(m, [("teardown", ())])

@pytest.mark.parametrize("second", ["invite", "appoint"])
def test_sibling_fork(loopback_server, monkeypatch, second):
    monkeypatch.setattr(smm, "coverage_event", lambda _n: None)
    TeamLogMachine.server = loopback_server
    m = TeamLogMachine()
    run(m, [("invite_member", (D(device="A"),)), ("pull", (D(device="B"), None))])
    member = [u for u in m._active_members() if u != m._active_members()[0]][0]
    folder = m._folders("A")[0]
    for u in m._member_desktops(active=False):
        run(m, [("member_sync", (D(member=u),))])
    run(m, [("server_backup", ())])
    run(m, [("grant", (D(device="A", member=member, folder=folder), "write")), ("push", (D(device="A"), None))])
    run(m, [("server_restore", ())])
    if second == "invite":
        run(m, [("pull", (D(device="B"), None)), ("invite_member", (D(device="B"),)), ("push", (D(device="B"), None))])
    for i in range(3):
        run(m, [("pull", (D(device="A"), None)), ("push", (D(device="A"), None))])
    for u in m._member_desktops(active=False):
        run(m, [("member_sync", (D(member=u),))])
    run(m, [("settle", (D(**{"keep (n-th conflict)": ["local"]*8}),))])
    print("\n".join(m.log[-25:]))
    print("WAITING", m.waiting)
    assert run(m, [("teardown", ())])

def test_sibling_fork_persist(loopback_server, monkeypatch):
    monkeypatch.setattr(smm, "coverage_event", lambda _n: None)
    TeamLogMachine.server = loopback_server
    m = TeamLogMachine()
    run(m, [("invite_member", (D(device="A"),)), ("pull", (D(device="B"), None))])
    member = [u for u in m._active_members() if u != m._active_members()[0]][0]
    folder = m._folders("A")[0]
    for u in m._member_desktops(active=False):
        run(m, [("member_sync", (D(member=u),))])
    run(m, [("server_backup", ())])
    run(m, [("grant", (D(device="A", member=member, folder=folder), "write")), ("push", (D(device="A"), None))])
    run(m, [("member_sync", (D(member=member),))])  # the member sees the grant record
    run(m, [("server_restore", ())])
    run(m, [("pull", (D(device="B"), None)), ("invite_member", (D(device="B"),)), ("push", (D(device="B"), None))])
    dev = m.devices["A"]
    from sezam.vault.team_log_local import TeamLogMismatch
    for i in range(3):
        for name, fn in (("full", lambda: dev.client.full_resync(confirmed=True)), ("pull", dev.client.pull), ("push", dev.client.push)):
            try:
                fn(); print("A", name, i, "ok")
            except Exception as exc:
                print("A", name, i, "RAISED", type(exc).__name__, getattr(exc, "cause", None), str(exc)[:250])
        mdev = m.members[member]
        try:
            m._member_sync(member); print("member sync ok", m.log[-1][:250])
        except Exception as exc:
            print("member RAISED", type(exc).__name__, str(exc)[:300])
    r = dev.client.team_log_refusal()
    print("A refusal", r and (r.cause, str(r)[:200]))
    print("\n".join(m.log[-8:]))
