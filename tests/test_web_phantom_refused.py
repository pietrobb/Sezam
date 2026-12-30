"""Plan WP0 (c) and (d), R13 deep tldk3: a web write refused for the team log the server lost is the user's own.

With the server's team log lost, the page's create of a folder was refused
as one atomic batch: 409 atomic_batch_conflict, the folder's new key refused
with code team_log_required (an admin object of an account that founded no
log there). The page kept the folder and its key queued and its retry in the
settle landed them. The state machine failed the step ("Atomic batch
conflict"), and its settle then called the folder a phantom ("holds ...,
which no device ever wrote"): the write was never recorded. It now accepts
that refusal while the server holds no log, asserting the page keeps what it
posted queued, and records a refused write the page keeps queued as W's.

These tests check, with their own eyes, what that relies on:
- replaying the pinned program, the refused step posted the folder the user
  named and its key, nothing else; the server refused every object it named
  with team_log_required while it held no team log, and took nothing; the
  page kept both queued; after the settle both are on the server, signed by
  the admin's account, and the page shows the folder by the user's name
  where the user put it (mutant OW1, a page that queues a folder the user
  never made beside the real one, fails here and in the oracle);
- and that what the page shows comes from someone who may write it: folders
  an account the server made up signed below the account's root ('Eve', a
  server-injected writer) are refused by the page, before and after a full
  reload of the page.
"""

from __future__ import annotations

import pytest
from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from tests import property_seeds
from tests import test_sync_state_machine as machine_module
from tests.test_sync_state_machine import NODE, TeamLogMachine, _Scripted, loopback_server  # noqa: F401

PROGRAM = "TeamLogMachine-r13-tldk3-web-write-refused-for-the-lost-log-stays-queued"

pytestmark = pytest.mark.skipif(not NODE, reason="the web tab needs Node >= 24.7")


def _sync_posts(result: dict) -> list[dict]:
    return [c for c in result["calls"] if c["method"] == "POST" and c.get("path") == "/api/sync"]


def _replay() -> dict:
    seen: dict = {"steps": [], "end": None}

    class Watched(TeamLogMachine):
        def _web_write(self, obj, state, label, action, failure, **step):
            ids_before = {o["id"] for o in self.db._storage["vault_objects"]}
            calls_at = len(seen["steps"])
            real_do = self.web.do

            def do(act, **kw):
                result = real_do(act, **kw)
                seen["steps"].append({
                    "label": label, "state": state, "name": step.get("name"), "result": result,
                    "server_log": self._server_log(), "ids_before": ids_before,
                    "ids_after": {o["id"] for o in self.db._storage["vault_objects"]},
                })
                return result

            self.web.do = do
            try:
                return super()._web_write(obj, state, label, action, failure, **step)
            finally:
                if self.web is not None:
                    self.web.do = real_do
                del seen["steps"][calls_at + 1:]

        def _check_members(self):
            seen["end"] = {
                "objects": {o["id"]: dict(o) for o in self.db._storage["vault_objects"]},
                "admin": self.devices["A"].vault.db.get_meta("user_id"),
                "root": self.devices["A"].vault.db.get_meta("root_node_id"),
                "web": self._web_snap(self.web_view) if self.web is not None and not self.web_ended else None,
                "web_dirty": list(self.web_view.get("dirty") or []) if self.web_view else None,
            }
            super()._check_members()

    program = next(p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == PROGRAM)

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        seen.update(steps=[], end=None)
        property_seeds._run_program(Watched, program)

    once()
    return seen


def test_the_refused_write_the_page_keeps_queued_is_the_users_own(loopback_server):  # noqa: F811
    TeamLogMachine.server = loopback_server
    seen = _replay()
    refused = [s for s in seen["steps"] if any(c.get("status") == 409 for c in _sync_posts(s["result"]))]
    assert len(refused) == 1, [s["label"] for s in refused]
    step = refused[0]
    result = step["result"]
    assert step["label"].startswith("create folder ") and step["state"] == (True, step["name"], "ROOT"), step["label"]
    # The server held no team log and refused every object it named with
    # team_log_required; it took nothing of the batch.
    assert step["server_log"] == []
    (post,) = [c for c in _sync_posts(result) if c.get("status") == 409]
    assert post.get("code") == "atomic_batch_conflict" and post.get("refused"), post
    assert all(r["code"] == "team_log_required" for r in post["refused"]), post["refused"]
    posted = set(post["objects"])
    assert not posted & (step["ids_after"] - step["ids_before"]), "the refused batch landed in part"
    # What the page posted: the folder and its key, nothing else; both stay queued.
    keys = set(post.get("keys") or [])
    assert len(keys) == 1 and len(posted - keys) == 1, post
    (folder,) = posted - keys
    assert posted <= set(result["view"]["dirty"]), result["view"]["dirty"]
    # After the settle the retry landed both, signed by the admin's account,
    # and the page shows the folder by the user's name below the root.
    end = seen["end"]
    assert end is not None, "the settle did not reach its checks"
    for obj in posted:
        row = end["objects"].get(obj)
        assert row is not None and not row.get("is_deleted"), f"{obj} never landed"
        assert row["signature_user_id"] == end["admin"] and row["owner_id"] == end["admin"], row
    assert end["objects"][folder]["parent_ref"] == end["root"]
    assert end["web"] is not None and end["web"].get(folder) == (True, step["name"], "ROOT"), end["web"]
    assert not end["web_dirty"], end["web_dirty"]


def test_folders_a_made_up_account_signed_are_refused_by_the_page(loopback_server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(machine_module, "coverage_event", lambda _name: None)  # outside a Hypothesis run
    TeamLogMachine.server = loopback_server
    machine = TeamLogMachine()
    try:
        folder = machine._folders("A")[0]
        machine.push(_Scripted(device="A"), None)
        machine.open_web_tab()
        machine.server_makes_up_a_member(_Scripted(device="A", folder=folder, eve_writes="root"))
        assert machine.forged_by_made_up, "her folders did not land\n" + machine._trace()
        on_server = {o["id"] for o in machine.db._storage["vault_objects"]}
        assert machine.forged_by_made_up <= on_server
        for how in ("refresh", "reload"):
            if how == "refresh":
                machine.web_refresh(None)
            else:
                machine.web_reload()
            view = machine.web_view
            shown = {n["id"]: n for n in view.get("nodes", [])}
            readable = {i for i, n in shown.items() if not n.get("undecryptable")}
            assert not machine.forged_by_made_up & readable, (
                f"the page shows {sorted(machine.forged_by_made_up & readable)} ({how}), written by an "
                "account the server made up\n" + machine._trace())
            assert not machine.forged_by_made_up & set(view.get("dirty") or []), view.get("dirty")
            assert not machine.forged_by_made_up & set(machine._web_snap(view)), machine._trace()
        machine._settle(lambda _obj: "server")
    finally:
        machine.teardown()
