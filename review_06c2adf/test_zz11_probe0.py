import pytest
from hypothesis import HealthCheck, reproduce_failure, settings
from hypothesis.stateful import get_state_machine_test
from tests.test_sync_state_machine import SecondAdminMachine, loopback_server, snapshot  # noqa
BLOB = b'AXichY2xCgJBDERnrrWwU0QQQUGszsMDC0F44Kf4/99gslmxErPZ2Ulg54kXRy5m4CrbinIzVm+V1iZLmAUSJ6WuzDpM2k3cPXOfDk3tWKe5M7U3sniwY8vsX0QX70tUEcW5h+f5gG7mGc30L6/ixJIxfg5vVwoSGA=='
REPORT = []
class P(SecondAdminMachine):
    def _learn(self, device, snap):
        try:
            return super()._learn(device, snap)
        except AssertionError:
            bad = [o for o, s in snap.items() if s[1].startswith("<unreadable")]
            for d, dev in self.devices.items():
                try:
                    s = snapshot(dev.vault)
                    REPORT.append((d, {o: s.get(o, ("-", "absent"))[1][:70] for o in bad}))
                except Exception as e:
                    REPORT.append((d, repr(e)[:100]))
            for o in bad:
                for d, dev in self.devices.items():
                    try:
                        r = dev.vault.db.fetchone("SELECT dek_id FROM nodes WHERE id=?", (o,))
                        k = dev.vault.db.fetchone("SELECT 1 FROM deks WHERE id=?", (r["dek_id"],)) if r else None
                        REPORT.append((d, o, dict(r) if r else None, "has dek" if k else "no dek"))
                    except Exception as e:
                        REPORT.append((d, o, repr(e)[:120]))
            if device == "C" and not getattr(self, "_probed", False):
                self._probed = True
                c = self.devices["C"].client
                pw = self._account_password()
                for label, fn in (("adopt", lambda: c.adopt_rotated_key_material(self.devices["C"].vault, pw)), ("pull", lambda: c.pull()), ("pull2", lambda: c.pull()), ("push", lambda: c.push()), ("full_resync", lambda: c.full_resync(confirmed=True)), ("pull3", lambda: c.pull())):
                    try:
                        r = fn(); REPORT.append(("C-after", label, str(r)[:120]))
                    except Exception as e:
                        REPORT.append(("C-after", label, "EXC " + repr(e)[:200]))
                    s2 = snapshot(self.devices["C"].vault)
                    REPORT.append(("C-after", label, sum(1 for o in bad if s2.get(o, ("", "x"))[1].startswith("<unreadable")), "of", len(bad), "unreadable"))
            raise
def test_p(loopback_server):
    P.server = loopback_server
    t = get_state_machine_test(P, settings=settings(max_examples=300, stateful_step_count=25, deadline=None, derandomize=False, database=None, suppress_health_check=list(HealthCheck), print_blob=True))
    try:
        reproduce_failure('6.170.15', BLOB)(t)()
    finally:
        for r in REPORT: print("REPORT", r)
