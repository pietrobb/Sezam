from hypothesis import HealthCheck, reproduce_failure, settings
from hypothesis.stateful import get_state_machine_test
from tests.test_sync_state_machine import TeamLogMachine, loopback_server, snapshot, _withholding_rekey_archives  # noqa
BLOB = b'AXicY3CUdBRicARCBkdFKM0NJvWgPDEgFgGzZBytHS1R1EBIHaiYNohmhLCZHKUchRkdHRgYGBgZCANGBkcuR1GQRj6QEUCuoSOnozLYKHlHQagFMIu0GKC2GIAsYgTTDCAa2YWsjsZgFoitD2eZQdkgBNLCCACwhhnH'
R = []
class P(TeamLogMachine):
    def _withhold_archives_from_a_new_device(self):
        st = self.db._storage
        objs = st["vault_objects"]
        with _withholding_rekey_archives():
            vault = self._new_vault(self.tmp / "probefresh")
        rows = vault.db.fetchall("SELECT id, dek_id FROM nodes")
        stale = [(r["id"], r["dek_id"], self.fresh_bindings[r["id"]]) for r in rows
                 if r["id"] in self.fresh_bindings and r["dek_id"] != self.fresh_bindings[r["id"]]]
        R.append(("stale", stale))
        R.append(("members", {n: getattr(m, "user_id", None) for n, m in self.members.items()}))
        R.append(("revoked_members_attr", [a for a in dir(self) if "revok" in a.lower()][:10]))
        for fid, bad, good in stale:
            node = next((o for o in objs if o["id"] == fid), None)
            R.append(("server node", {k: (v if not isinstance(v, (bytes, str)) or len(str(v)) < 60 else str(v)[:60]) for k, v in (node or {}).items()}))
            for dek in (bad, good):
                env = [(o.get("target_user_id"), o.get("is_deleted")) for o in objs if o.get("object_type") == "envelope" and o.get("parent_ref") == dek]
                arch = [(o["id"], o.get("parent_ref"), o.get("is_deleted")) for o in objs if o.get("object_type") == "dek_archive" and (o.get("parent_ref") in (dek, fid))]
                R.append(("dek", dek, "bad" if dek == bad else "honest", "envelopes->", env, "archives", arch))
            snap = snapshot(vault)
            R.append(("fresh reads folder?", snap.get(fid)))
            # entries in that folder readable?
            ents = vault.db.fetchall("SELECT id FROM entries WHERE node_id=?", (fid,)) if True else []
            R.append(("entries in folder", [ (e["id"], snap.get(e["id"], ("", "?"))[1][:40]) for e in ents]))
        R.append(("all archives", [(o["id"], o.get("parent_ref"), o.get("is_deleted")) for o in objs if o.get("object_type") == "dek_archive"]))
        vault.lock()
        return super()._withhold_archives_from_a_new_device()
def test_p(loopback_server):
    P.server = loopback_server
    t = get_state_machine_test(P, settings=settings(max_examples=300, stateful_step_count=25, deadline=None, derandomize=False, database=None, suppress_health_check=list(HealthCheck), print_blob=True))
    try:
        reproduce_failure('6.170.15', BLOB)(t)()
    finally:
        for r in R: print("R", r)
