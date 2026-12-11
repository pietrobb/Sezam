"""Item 5: update_entry on device L races a pull of device P's newer version of E."""
import threading, time
import pytest
from sezam import cli
from sezam.vault.crud import Vault
from tests.test_integration_client_server import server, _vault, _client, PASSWORD  # noqa


def _setup(url, tmp_path):
    cli._poll_for_approval = lambda *a, **k: None
    P = _vault(tmp_path / "P", "admin")
    cli._server_connect_flow(url, P, PASSWORD)
    cp = _client(P, url)
    f = P.create_node("F")
    e = P.create_entry(f, "E", [{"key": "password", "value": "v1", "sensitive": True}])
    cp.push()
    L = _vault(tmp_path / "L", "admin")
    cli._server_connect_flow(url, L, PASSWORD)
    cl = _client(L, url)
    cl.pull()
    assert L.read_entry(e)["name"] == "E"
    P.update_entry(e, name="P-edit")
    cp.push()
    return P, cp, L, cl, e


@pytest.mark.parametrize("where", ["same_thread_in_txn", "thread_in_txn", "other_conn_in_txn",
                                   "before_apply_of_E_thread", "post_commit_same_thread",
                                   "post_commit_other_conn"])
def test_race(server, tmp_path, where):
    url, db = server
    P, cp, L, cl, e = _setup(url, tmp_path)
    threads = []

    def edit_same():
        L.update_entry(e, name="L-edit")

    def edit_other():
        o = Vault(L.path); o.unlock(PASSWORD); o.update_entry(e, name="L-edit"); o.lock()

    hooks = []
    if where == "same_thread_in_txn":
        orig = cl._detach_orphan_deks
        def h(*a, **k):
            edit_same(); return orig(*a, **k)
        cl._detach_orphan_deks = h
    elif where in ("thread_in_txn", "other_conn_in_txn"):
        orig = cl._detach_orphan_deks
        def h(*a, **k):
            t = threading.Thread(target=edit_same if where == "thread_in_txn" else edit_other)
            t.start(); threads.append(t); time.sleep(0.3)
            return orig(*a, **k)
        cl._detach_orphan_deks = h
    elif where == "before_apply_of_E_thread":
        orig = cl._apply_pulled_object
        def h(obj, *a, **k):
            if obj.get("id") == e and not threads:
                t = threading.Thread(target=edit_same); t.start(); threads.append(t); time.sleep(0.3)
            return orig(obj, *a, **k)
        cl._apply_pulled_object = h
    elif where == "post_commit_same_thread":
        orig = cl._reseal_under_successors
        def h(*a, **k):
            if not threads:
                threads.append(None); edit_same()
            return orig(*a, **k)
        cl._reseal_under_successors = h
    elif where == "post_commit_other_conn":
        orig = cl._seal_to_rotated_members
        def h(*a, **k):
            if not threads:
                threads.append(None); edit_other()
            return orig(*a, **k)
        cl._seal_to_rotated_members = h
    r = cl.pull()
    for t in threads:
        if t: t.join(20)
    print(where, "PULL1 conflicts", [c["id"][-4:] for c in r.get("conflicts", [])], "name now", L.read_entry(e)["name"])
    # restore
    for n in ("_detach_orphan_deks", "_apply_pulled_object", "_reseal_under_successors", "_seal_to_rotated_members"):
        cl.__dict__.pop(n, None)
    seen_conflict = bool(r.get("conflicts"))
    for i in range(3):
        rp = cl.pull()
        pu = cl.push()
        pc = [c["id"][-4:] for c in rp.get("conflicts", [])]
        seen_conflict |= bool(pc)
        print(where, i, "pull conflicts", pc, "push acc", len(pu.get("accepted", [])),
              "push conf", [(c["id"][-4:], c.get("error"), c.get("code")) for c in pu.get("conflicts", [])])
    outbox = [dict(x) for x in L.db.fetchall("SELECT kind, object_id, state FROM outbox WHERE kind='write'")]
    sc = [dict(x)["object_id"][-4:] for x in L.db.fetchall("SELECT object_id FROM sync_conflicts")]
    from sezam.vault.pending_states import pending_states
    print(where, "OUTBOX", outbox, "SYNC_CONFLICTS", sc, "STATES", [(s.key, s.summary[:120]) for s in pending_states(L)])
    if seen_conflict and sc:
        cl.resolve_conflict(e, "local"); pu = cl.push()
        print(where, "after resolve local push acc", len(pu.get("accepted", [])), pu.get("conflicts"))
    cp.pull()
    print(where, "RESULT P sees", P.read_entry(e)["name"], "L sees", L.read_entry(e)["name"])
    stuck = outbox and not sc
    assert not stuck, "edit queued with no conflict shown"


def test_push_before_pull(server, tmp_path):
    url, db = server
    P, cp, L, cl, e = _setup(url, tmp_path)
    L.update_entry(e, name="L-edit")
    pu = cl.push()
    print("PF push conf", [(c["id"][-4:], c.get("error"), c.get("code")) for c in pu.get("conflicts", [])])
    from sezam.vault.pending_states import pending_states
    print("PF STATES", [(s.key, s.summary[:160]) for s in pending_states(L)])
    for i in range(2):
        rp = cl.pull(); pu = cl.push()
        print("PF", i, "pull conf", [c["id"][-4:] for c in rp.get("conflicts", [])], "push conf", len(pu.get("conflicts", [])))
    sc = [x["object_id"] for x in L.db.fetchall("SELECT object_id FROM sync_conflicts")]
    assert e in sc
    cl.resolve_conflict(e, "local"); pu = cl.push(); cp.pull()
    print("PF RESULT", P.read_entry(e)["name"])
