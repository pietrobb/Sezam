"""R13: a restore of set-aside changes sends what waits for no re-key (the narrowed oracle).

The page restored two changes it had set aside: an edit of an entry in a team
folder that waits for a re-key, and an edit of an entry outside every team
folder. It held the first back ('folder waits for a re-key') and sent the
second. The state machine took any object sent in that step for one sent into
the waiting folder. It now checks the folder of each object sent; this test
replays the program and checks what that relies on: the page really sent a
change, none of the sent ones sits in a folder that waits, the server took
them, and the held-back change is still queued and the server's copy of its
entry is the one from before.

I12: the admin's page now makes that re-key itself when it signs in. Here it
does not get through until the page restored the changes, so the folder still
waits at the restore; the settle at the end then lets it through.
"""

from __future__ import annotations

import re

from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from tests import property_seeds
from tests.test_sync_state_machine import TeamLogMachine, loopback_server  # noqa: F401  (fixture)
from tests.web_tab import WebTab

_OWN_REKEY = {"method": "POST", "path": "/api/sync", "mode": "before", "rekey": True, "always": True}
PROGRAM = "TeamLogMachine-r13-d9-restore-sends-what-does-not-wait"


def test_the_restore_sends_only_what_waits_for_no_rekey(loopback_server, monkeypatch):  # noqa: F811
    TeamLogMachine.server = loopback_server
    seen: list[dict] = []
    stopped: list[str] = []

    class Recording(TeamLogMachine):
        def _web_do(self, action, label, **step):
            versions = {o["id"]: o["version"] for o in self.db._storage["vault_objects"]}
            result = super()._web_do(action, label, **step)
            error = result["error"] or ""
            if action == "restore_set_aside" and "folder waits for a re-key" in error:
                sent = [i for call in result["calls"] for i in call.get("objects") or []]
                held = re.findall(r"([0-9A-HJKMNP-TV-Z]{26}): vault\.team_log_refused", error)
                now = {o["id"]: o["version"] for o in self.db._storage["vault_objects"]}
                seen.append({
                    "sent": sent,
                    "sent_into_a_waiting_folder": [i for i in sent if self._web_write_waits_for_a_rekey({"id": i})],
                    "not_taken": [i for i in sent if now.get(i, 0) <= versions.get(i, 0)],
                    "held": held,
                    "held_not_waiting": [i for i in held if not self._web_write_waits_for_a_rekey({"id": i})],
                    "held_not_queued": [i for i in held if i not in result["view"]["dirty"]],
                    "held_changed_on_the_server": [i for i in held if now.get(i) != versions.get(i)],
                })
            return result

    page_does = WebTab.do

    def without_its_own_rekey(tab, action, **step):
        if seen or "fail" in step:
            return page_does(tab, action, **step)
        result = page_does(tab, action, fail=dict(_OWN_REKEY), **step)
        if (result.pop("failure", None) or {}).get("fired"):  # not a failure of the program's step
            stopped.append(action)
        return result

    monkeypatch.setattr(WebTab, "do", without_its_own_rekey)
    program = next(p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == PROGRAM)

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        seen.clear()
        stopped.clear()
        property_seeds._run_program(Recording, program)

    once()
    assert seen, "the program no longer restores a change into a folder that waits for a re-key"
    assert "login" in stopped, "the page did not try to make the re-key the folder waits for"
    (step,) = seen
    assert step["sent"] and step["held"], step
    for wrong in ("sent_into_a_waiting_folder", "not_taken", "held_not_waiting", "held_not_queued",
                  "held_changed_on_the_server"):
        assert not step[wrong], (wrong, step)
