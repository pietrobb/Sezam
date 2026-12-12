import re, pytest
from zz13 import dbg
from tests.test_sync_state_machine import loopback_server, snapshot  # noqa
from sezam.vault.rekey_abandon import abandon_pending_rekey
from sezam.vault import revocation
@pytest.mark.parametrize("name", ["sa90", "sa91", "sa92", "sa93"])
def test_d(loopback_server, name):
    def inspect(run, exc):
        msg = str(exc or "")
        if not exc:
            try: run._settle(lambda _o: "server")
            except AssertionError as e: msg = str(e)
        print("CASE", name, msg[:110])
        m = re.match(r"(\w+): push raised", msg)
        if not m: return
        dev = run.devices[m.group(1)]
        def push(label):
            try:
                r = revocation.push_with_queued_revocations(dev.vault, dev.client); print("  ", label, "push ok", str(r)[:100]); return True
            except Exception as e:
                print("  ", label, "push raised", type(e).__name__, str(e)[:130]); return False
        for i in range(3):
            if push(f"retry{i}"): break
        else:
            try:
                print("   abandon-rekey ->", str(abandon_pending_rekey(dev.client))[:120])
            except Exception as e:
                print("   abandon-rekey raised", type(e).__name__, str(e)[:160])
            for i in range(2):
                if push(f"after-abandon{i}"): break
        try:
            print("   pull ->", str(dev.client.pull())[:80])
        except Exception as e:
            print("   pull raised", type(e).__name__, str(e)[:160])
        bad = {o: s for o, s in snapshot(dev.vault).items() if str(s[1]).startswith("<unreadable")}
        print("   unreadable on device:", len(bad), "dirty:", len(dev.vault.db.fetchall("SELECT 1 FROM outbox")))
    dbg.run_program(name, loopback_server, inspect)
