"""R13 d13-tle1 on 3fd372c: a write the page holds set aside when the user
accepts the restored server is not lost, and is followed until it is back.

W signs in with the old password; A changes the password and the server is
lost and reseeded. W's edit is posted and refused (error.session_ended: the
token was issued before the account's row was made again, e042a12). On the
reload with the new password the page sets its queue aside, sealed under the
old KEK (D2), and asks whether the server was restored. The user says yes: the
edit is neither queued nor in the takeover download (that file cannot hold a
record under another KEK), it is in the set-aside record, and the named way
out, restore_set_aside with the previous password, posts it.

The state machine's download check (_check_web_takeover_download, 551928c)
counted that edit as lost. It now leaves out a write the set-aside record
holds, read from the record itself (_web_held_set_aside), and follows it: on
the server, queued again, or still in the record, never silently gone
(_check_web_set_aside_held, at each step and at the settle, whose way out
performs the restore).

These tests check with their own eyes what that narrowing relies on, and
attack it:
- the pinned programs: at the accept, the edit is not queued, not in the
  download, and in the set-aside record; the restore posts it (200), and A
  holds it at the end;
- a page whose set-aside record does not give the edit back: the download
  check still wants it in the file (the flag alone exempts nothing);
- a page whose restore drops the edit it held set aside: the run fails as
  "held set aside ... is gone". In the pins the reload that accepts and
  restores is the teardown settle's, so the settle's own check catches it;
  with one more program step (web_reload) the accept and the restore happen
  at a step, and the per-step invariant (web_set_aside_writes_not_gone)
  catches it at that step, before the settle; an honest page passes there.

R13 sadk2 (SecondAdminMachine): the restore queues the held rename again,
sealed anew from the kept key under the folder's current one, and its push
meets a newer server copy (re-keyed above the rename's base after the
reseed): a conflict, which the settle's "use the server's version" for that
very object discards. The check followed the write only between steps, so
it called that choice a loss. The choice for that object discharges it
(_web_use_server) when the page showed the rename for it at the choice;
these tests check the path with their own eyes, and that a restore dropping
the rename is still named gone, also while the user resolves a conflict of
another object, or of that same folder shown without the rename (its local
version the server's copy), or of another object while the page still shows
the dropped rename (the object condition alone stops that one).
"""

from __future__ import annotations

import copy
import json
import shutil

import pytest
from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from tests import property_seeds, web_tab
from tests.test_sync_state_machine import WEB, SecondAdminMachine, TeamLogMachine, loopback_server, snapshot  # noqa: F401

MIN = "TeamLogMachine-r13-d13-tle1-min-reseed-revives-no-revoked-token"
FULL = "TeamLogMachine-r13-d13-tle1-reseed-revives-no-revoked-token"
SADK2 = "SecondAdminMachine-r13-sadk2-web-restore-reseals-from-the-kept-key"


def _program(name: str, extra: tuple[str, ...] = ()) -> dict:
    program = copy.deepcopy(next(p for p in property_seeds.load_programs("test_sync_state_machine.py")
                                 if p["name"] == name))
    program["steps"] += [{"rule": rule, "args": {}, "draws": []} for rule in extra]
    return program


def _run(machine_class, name: str, extra: tuple[str, ...] = ()) -> None:
    program = _program(name, extra)

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        property_seeds._run_program(machine_class, program)

    once()


def _last_web_write(machine):
    return [e for e in machine.events.values() if e.device == WEB and e.kind == "write"][-1]


@pytest.mark.parametrize("name", [MIN, FULL])
def test_the_edit_set_aside_at_the_accept_is_posted_by_the_restore(loopback_server, name):  # noqa: F811
    TeamLogMachine.server = loopback_server
    seen: dict = {}

    class Watched(TeamLogMachine):
        def _web_accepted_restore(self, result):
            super()._web_accepted_restore(result)
            if not any("rollback_confirm" in c for c in result.get("confirms") or []):
                return
            edit = _last_web_write(self)
            data = self.web.do("read_set_aside", passwords=[self.web_password]).get("data") or {}
            seen["accept"] = {
                "edit": edit,
                "queued": edit.obj in set(result["view"]["dirty"]) | set(result["view"]["conflicts"]),
                "downloaded": any(edit.obj in {o.get("id") for o in json.loads(t).get("objects") or []}
                                  for t in result.get("downloads") or []),
                "in_record": any(edit.obj in r["objects"] for r in (data.get("records") or {}).values()
                                 if r["password"]),
            }

        def _web_do(self, action, label, **step):
            result = super()._web_do(action, label, **step)
            if action == "restore_set_aside" and "accept" in seen:
                obj = seen["accept"]["edit"].obj
                seen["posted"] = [c.get("status") for c in result["calls"] if c["method"] == "POST"
                                  and c.get("path") == "/api/sync" and obj in (c.get("objects") or [])]
            return result

        def _withhold_archives_from_a_new_device(self):
            super()._withhold_archives_from_a_new_device()
            if "accept" in seen and "end" not in seen:
                edit = seen["accept"]["edit"]
                seen["end"] = edit.id in self._closure(edit.obj, snapshot(self.devices["A"].vault).get(edit.obj))

    _run(Watched, name)
    accept = seen["accept"]
    assert accept["edit"].state[1].startswith("E"), accept
    assert not accept["queued"] and not accept["downloaded"] and accept["in_record"], accept
    assert 200 in seen.get("posted", []), seen
    assert seen.get("end") is True, seen


def _patched_page(tmp_path, monkeypatch, old: str, new: str) -> None:
    text = web_tab.APP_JS.read_text(encoding="utf-8")
    assert text.count(old) == 1, "the page no longer has the code this attack changes"
    patched = tmp_path / "js" / "app.js"  # next to the teamlog.js the tab loads beside it
    patched.parent.mkdir()
    shutil.copy(web_tab.APP_JS.with_name("teamlog.js"), patched.with_name("teamlog.js"))
    patched.write_text(text.replace(old, new), encoding="utf-8")
    monkeypatch.setattr(web_tab, "APP_JS", patched)


def test_a_record_that_does_not_give_the_edit_back_still_needs_the_download(  # noqa: F811
        loopback_server, tmp_path, monkeypatch):
    """The page has a set-aside record (the view's flag is up), but opened
    with the old password it holds no node or entry: the edit is lost, and the
    download check still wants it in the file."""
    _patched_page(
        tmp_path, monkeypatch,
        "            return { oldKek, objects: JSON.parse(new TextDecoder().decode(plaintext)).objects || {} };\n",
        "            const all = JSON.parse(new TextDecoder().decode(plaintext)).objects || {};\n"
        "            return { oldKek, objects: Object.fromEntries(Object.entries(all).filter(\n"
        "                ([, o]) => !['node', 'entry'].includes(o.object_type))) };\n",
    )
    TeamLogMachine.server = loopback_server
    with pytest.raises(AssertionError, match=r"W: the restored server was accepted without \['[0-9A-Z]{26}'\] "
                                             r"in the downloaded file"):
        _run(TeamLogMachine, MIN)


DROP_ON_RESTORE = (
    "        for (const object of Object.values(objects)) {\n"
    "            if (['node', 'entry'].includes(object.object_type)) {\n",
    "        for (const object of Object.values(objects)) {\n"
    "            if (['node', 'entry'].includes(object.object_type)) continue;\n"
    "            if (['node', 'entry'].includes(object.object_type)) {\n",
)
GONE = r"held set aside when the restored server was accepted, is gone"


def test_an_edit_held_set_aside_that_the_restore_drops_is_caught(loopback_server, tmp_path, monkeypatch):  # noqa: F811
    """The edit really is in the set-aside record at the accept; the restore
    then discards the record without queueing it. The follow-up names it (here
    the settle's own check: the pin's accept and restore are the settle's)."""
    _patched_page(tmp_path, monkeypatch, *DROP_ON_RESTORE)
    TeamLogMachine.server = loopback_server
    with pytest.raises(AssertionError, match=GONE):
        _run(TeamLogMachine, MIN)


def _where_the_follow_up_ran(seen: list):
    """TeamLogMachine noting, for each follow-up check that held a write, the
    step it ran after ('settle' inside the teardown's settle) and how it ended
    ('gone', or what it still held)."""
    class Where(TeamLogMachine):
        def _settle(self, choose):
            self._in_settle = True
            try:
                return super()._settle(choose)
            finally:
                self._in_settle = False

        def _check_web_set_aside_held(self):
            if not self.web_set_aside_held:
                return super()._check_web_set_aside_held()
            where = "settle" if getattr(self, "_in_settle", False) else self.log[-1]
            try:
                super()._check_web_set_aside_held()
            except AssertionError:
                seen.append((where, "gone"))
                raise
            seen.append((where, sorted(self.web_set_aside_held)))
    return Where


def test_an_edit_the_restore_drops_at_a_step_is_caught_at_that_step(  # noqa: F811
        loopback_server, tmp_path, monkeypatch):
    """The same dropping restore, but the page reloads at a program step
    (web_reload), so the accept and the restore happen there, not in the
    settle: the per-step invariant names the loss right after that step,
    before the teardown's settle runs at all."""
    _patched_page(tmp_path, monkeypatch, *DROP_ON_RESTORE)
    TeamLogMachine.server = loopback_server
    seen: list = []
    with pytest.raises(AssertionError, match=GONE):
        _run(_where_the_follow_up_ran(seen), MIN, ("web_reload",))
    assert seen and seen[0][1] == "gone", seen
    assert seen[0][0] != "settle" and "W: restore set-aside changes" in seen[0][0], seen


def test_an_honest_restore_at_a_step_passes_and_discharges_at_that_step(loopback_server):  # noqa: F811
    """The honest page on the same step path: no false alarm, and the write
    the accept held set aside is discharged by the per-step check right after
    the step whose restore posted it (nothing is left for the settle)."""
    TeamLogMachine.server = loopback_server
    seen: list = []
    _run(_where_the_follow_up_ran(seen), MIN, ("web_reload",))
    assert seen and seen[0][1] == [], seen
    assert seen[0][0] != "settle" and "W: restore set-aside changes" in seen[0][0], seen
    assert all(where != "settle" for where, _ in seen), seen


def test_the_settle_restores_what_the_user_left_set_aside(loopback_server):  # noqa: F811
    """The user signs in and leaves the set-aside banner alone: the edit stays
    in the record, and the settle takes the way out the banner names
    (restore with the previous password), so it reaches the server."""
    TeamLogMachine.server = loopback_server
    seen: dict = {"left": 0, "restored": []}

    class LeavesTheBanner(TeamLogMachine):
        def _web_do(self, action, label, **step):
            if action == "restore_set_aside" and not seen["left"]:
                seen["left"] += 1
                return super()._web_do("refresh", "refresh (the set-aside banner left alone)", confirm=True)
            if action == "restore_set_aside":
                seen["restored"].append(label)
            return super()._web_do(action, label, **step)

        def _withhold_archives_from_a_new_device(self):
            super()._withhold_archives_from_a_new_device()
            seen.setdefault("held_at_end", dict(self.web_set_aside_held))

    _run(LeavesTheBanner, MIN)
    assert seen["left"] == 1 and seen["restored"], seen
    assert seen["held_at_end"] == {}, seen


# What the page's resealUnderFolderSuccessor did, read from the tab (sadk2).
RESEAL_WATCH = r"""
  async watch_reseals() {
    if (!context.__reseals) {
      context.__reseals = [];
      const reseal = context.resealUnderFolderSuccessor;
      context.resealUnderFolderSuccessor = async (object, ...rest) => {
        const out = await reseal(object, ...rest);
        context.__reseals.push({ id: object.id, from: page('payloadDekId')(object),
                                 to: out ? page('payloadDekId')(out) : null });
        return out;
      };
    }
    return null;
  },
  async reseals() { stepData = context.__reseals || []; context.__reseals = []; return null; },
"""


def _watching_reseals(monkeypatch) -> None:
    marker = "const tabActions = {\n"
    assert web_tab.TAB.count(marker) == 1, "the tab no longer has the actions this test adds to"
    monkeypatch.setattr(web_tab, "TAB", web_tab.TAB.replace(marker, marker + RESEAL_WATCH))


def test_sadk2_the_restore_reseals_the_rename_and_the_choice_for_it_discards_it(loopback_server, monkeypatch):  # noqa: F811
    """The sadk2 pin with its own eyes: W's rename is held set aside at the
    accept (not queued, not downloaded, in the record); the restore seals it
    again under another key (the folder's current one, from the kept key) and
    posts it; the server holds a newer copy of that folder, so it waits as a
    conflict; "use the server's version" is chosen for that very object, and
    the run passes with the rename discarded by that choice."""
    _watching_reseals(monkeypatch)
    SecondAdminMachine.server = loopback_server
    seen: dict = {"reseals": [], "chosen": []}

    class Watched(SecondAdminMachine):
        def _web_accepted_restore(self, result):
            super()._web_accepted_restore(result)
            if not any("rollback_confirm" in c for c in result.get("confirms") or []) or "accept" in seen:
                return
            edit = _last_web_write(self)
            data = self.web.do("read_set_aside", passwords=self._web_passwords()).get("data") or {}
            seen["accept"] = {
                "edit": edit,
                "held": edit.id in self.web_set_aside_held,
                "queued": edit.obj in set(result["view"]["dirty"]) | set(result["view"]["conflicts"]),
                "downloaded": any(edit.obj in {o.get("id") for o in json.loads(t).get("objects") or []}
                                  for t in result.get("downloads") or []),
                "in_record": any(edit.obj in r["objects"] for r in (data.get("records") or {}).values()
                                 if r["password"]),
            }

        def _web_do(self, action, label, **step):
            if action == "restore_set_aside":
                self.web.do("watch_reseals")
            if action == "use_server" and "accept" in seen:
                seen["chosen"].append(list(self.web_view["conflicts"]))
            result = super()._web_do(action, label, **step)
            if action == "restore_set_aside" and "accept" in seen:
                obj = seen["accept"]["edit"].obj
                seen["reseals"] += [r for r in self.web.do("reseals").get("data") or [] if r["id"] == obj]
                seen["posted"] = [c.get("status") for c in result["calls"] if c["method"] == "POST"
                                  and c.get("path") == "/api/sync" and obj in (c.get("objects") or [])]
                seen["conflict_after_restore"] = obj in result["view"]["conflicts"]
            return result

        def _withhold_archives_from_a_new_device(self):
            super()._withhold_archives_from_a_new_device()
            if "accept" in seen and "end" not in seen:
                edit = seen["accept"]["edit"]
                seen["end"] = {"held": dict(self.web_set_aside_held), "traced": edit.id in self.traced,
                               "on_server": edit.id in self.server_known.get(edit.obj, ())}

    _run(Watched, SADK2)
    accept = seen["accept"]
    assert accept["held"] and not accept["queued"] and not accept["downloaded"] and accept["in_record"], accept
    obj = accept["edit"].obj
    assert any(r["from"] and r["to"] and r["from"] != r["to"] for r in seen["reseals"]), seen
    assert seen.get("posted") and seen.get("conflict_after_restore"), seen
    assert [obj] in seen["chosen"], seen
    assert seen["end"] == {"held": {}, "traced": True, "on_server": False}, seen


def test_sadk2_a_restore_that_drops_the_rename_is_still_caught(loopback_server, tmp_path, monkeypatch):  # noqa: F811
    """The same program on a page whose restore drops the rename it held set
    aside: no conflict, no choice for it, and the settle names it gone."""
    _patched_page(tmp_path, monkeypatch, *DROP_ON_RESTORE)
    SecondAdminMachine.server = loopback_server
    with pytest.raises(AssertionError, match=GONE):
        _run(SecondAdminMachine, SADK2)


# The restore drops the rename and leaves another object (the renamed
# folder's parent) in conflict: the user's choice is made, not for it.
DROP_WITH_ANOTHER_CONFLICT = (
    DROP_ON_RESTORE[0],
    "        for (const object of Object.values(objects)) {\n"
    "            if (['node', 'entry'].includes(object.object_type) && state.syncObjects?.[object.parent_ref]) {\n"
    "                const other = state.syncObjects[object.parent_ref];\n"
    "                state.syncConflicts = { ...state.syncConflicts, [other.id]: {\n"
    "                    local_object: { ...other }, server_object: other, detected_at: Date.now() } };\n"
    "                continue;\n"
    "            }\n"
    "            if (['node', 'entry'].includes(object.object_type)) {\n",
)


def test_sadk2_a_choice_for_another_object_does_not_excuse_the_dropped_rename(loopback_server, tmp_path, monkeypatch):  # noqa: F811
    """The restore drops the rename while another object is in conflict, and
    the settle chooses "use the server's version" for that other object: the
    choice discharges no held write of another object, the rename is gone."""
    _patched_page(tmp_path, monkeypatch, *DROP_WITH_ANOTHER_CONFLICT)
    SecondAdminMachine.server = loopback_server
    chosen: list = []

    class Watched(SecondAdminMachine):
        def _web_do(self, action, label, **step):
            if action == "use_server" and self.web_set_aside_held:
                chosen.append((list(self.web_view["conflicts"]),
                               sorted(self.events[e].obj for e in self.web_set_aside_held)))
            return super()._web_do(action, label, **step)

    with pytest.raises(AssertionError, match=GONE):
        _run(Watched, SADK2)
    assert chosen and all(not set(conflicts) & set(held) for conflicts, held in chosen), chosen


# The restore drops the rename and puts the SAME folder in conflict, with the
# server's copy (without the rename) as the local version (review 1, B1): the
# choice is made for that object, but not for the rename it held set aside.
DROP_WITH_A_CONFLICT_WITHOUT_IT = (
    DROP_ON_RESTORE[0],
    "        for (const object of Object.values(objects)) {\n"
    "            if (['node', 'entry'].includes(object.object_type) && state.syncObjects?.[object.id]) {\n"
    "                const mine = state.syncObjects[object.id];\n"
    "                state.syncConflicts = { ...state.syncConflicts, [mine.id]: {\n"
    "                    local_object: { ...mine }, server_object: mine, detected_at: Date.now() } };\n"
    "                continue;\n"
    "            }\n"
    "            if (['node', 'entry'].includes(object.object_type)) {\n",
)


def test_sadk2_a_conflict_for_the_same_object_without_the_rename_is_still_caught(  # noqa: F811
        loopback_server, tmp_path, monkeypatch):
    """The restore drops the rename and leaves that same folder in conflict,
    shown with the server's name (the local version is the server's copy);
    the settle chooses "use the server's version" for exactly that folder.
    The choice discharges only a held write the page showed for its object,
    so the rename is still named gone."""
    _patched_page(tmp_path, monkeypatch, *DROP_WITH_A_CONFLICT_WITHOUT_IT)
    SecondAdminMachine.server = loopback_server
    chosen: list = []

    class Watched(SecondAdminMachine):
        def _web_do(self, action, label, **step):
            if action == "use_server" and self.web_set_aside_held:
                shown = self._web_snap(self.web_view)
                chosen.append([(self.events[e].obj, tuple(self.events[e].state), shown.get(self.events[e].obj))
                               for e in self.web_set_aside_held if self.events[e].obj in self.web_view["conflicts"]])
            return super()._web_do(action, label, **step)

    with pytest.raises(AssertionError, match=GONE):
        _run(Watched, SADK2)
    # The choice was made for the held write's own object, shown without it.
    assert chosen and any(chosen), chosen
    assert all(state != view for row in chosen for _obj, state, view in row), chosen


def test_sadk2_a_rename_shown_but_not_in_conflict_is_still_caught(loopback_server, tmp_path, monkeypatch):  # noqa: F811
    """Review 2 (B1): the restore drops the rename while another object (its
    parent) is in conflict, and the page still SHOWS the rename at the choice
    (display only: not queued, not in conflict, not in the record), modelled
    by the view the choice is checked against. The settle chooses "use the
    server's version" for that other object: the content condition alone
    would match the rename and excuse it; the object condition (its own
    object in the conflict list) does not, so the rename is named gone."""
    _patched_page(tmp_path, monkeypatch, *DROP_WITH_ANOTHER_CONFLICT)
    SecondAdminMachine.server = loopback_server
    seen: list = []

    class ShowsIt(SecondAdminMachine):
        def _web_discarded_set_aside(self, conflicts, shown):
            held = {self.events[e].obj: tuple(self.events[e].state) for e in self.web_set_aside_held}
            seen.append((list(conflicts), sorted(held)))
            return super()._web_discarded_set_aside(conflicts, {**shown, **held})

    with pytest.raises(AssertionError, match=GONE):
        _run(ShowsIt, SADK2)
    # The choice was made while the rename was held, for another object only.
    assert seen and all(held and not set(conflicts) & set(held) for conflicts, held in seen), seen
