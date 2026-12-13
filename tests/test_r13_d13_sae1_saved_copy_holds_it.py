"""R13 d13-sae1 (SecondAdminMachine): what a full resync or the page's
takeover counts as exported is in the file, and the named way out brings it back.

After B's reseed, C's full resync takes the server's state (RC1 rule b) and
saves its whole copy first; C's entry, sent and lost with the server, is held
then only by m6, a member B's log removed and the reseeded server does not
know. The state machine counted m6's copy as kept, so C's entry was neither
held nor exported ("written on C is gone everywhere"). It now credits a
member's copy only for that member's own writes (_only_the_page_had), and
checks the export in the saved copy (_check_saved_copy) and in the page's
download (_check_web_takeover_download).

These tests replay the pinned programs and check with their own eyes what the
narrowing relies on:
- desktop: at the end no admin device holds C's entry, m6 (removed by the
  server's log, unknown to the server) does; it is a row of C's newest saved
  copy, and 'sezam restore' of that copy (stage and install) brings it back
  to the server and to A in one step (saved_copy, F3);
- web: the page's own edit that only m6 still holds is in the file the page
  downloaded when the user accepted the restored server, and importing that
  file ('Import unsent changes') takes it in again; the reseeded server holds
  the item at another version, so the page shows it as a conflict (Retry /
  Use the server's version), not silently gone.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing

from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from tests import property_seeds
from tests.test_sync_state_machine import WEB, SecondAdminMachine, loopback_server, snapshot  # noqa: F401

DESKTOP = "SecondAdminMachine-r13-d13-sae1-min-full-resync-exports-what-only-a-removed-member-held"
FULL = "SecondAdminMachine-r13-d13-sae1-full-resync-exports-what-only-a-removed-member-held"


def _replay(name: str, look, downloads: list | None = None) -> dict:
    seen: dict = {}

    class Watched(SecondAdminMachine):
        def _web_accepted_restore(self, result):
            if downloads is not None and any("rollback_confirm" in c for c in result.get("confirms") or []):
                downloads.extend(result.get("downloads") or [])
            super()._web_accepted_restore(result)

        def _withhold_archives_from_a_new_device(self):
            # After every settled check: the machine as the user leaves it.
            super()._withhold_archives_from_a_new_device()
            if "end" not in seen:
                seen["end"] = look(self)

    program = next(p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == name)

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        seen.clear()
        if downloads is not None:
            downloads.clear()
        property_seeds._run_program(Watched, program)

    once()
    assert "end" in seen, "the replay did not reach the settled checks"
    return seen["end"]


def _only_a_removed_member_held(machine, device: str) -> tuple[dict, dict]:
    """``device``'s live writes whose state no admin device's copy holds or
    builds on at the end ({obj: state}), and the members holding that state."""
    admins = [snapshot(dev.vault) for dev in machine.devices.values()]
    gone = {e.obj: e.state for e in machine.events.values()
            if e.device == device and e.kind == "write" and e.state[0]
            and not any(e.id in machine._closure(e.obj, snap.get(e.obj)) for snap in admins)}
    holders = {obj: {m.name: machine._member_status(u) for u, m in machine.members.items()
                     if m.vault is not None and machine._member_snap(m).get(obj) == state}
               for obj, state in gone.items()}
    return gone, holders


def _held_by_a(machine, gone: dict) -> dict:
    snap = snapshot(machine.devices["A"].vault)
    return {obj: snap.get(obj) for obj in gone}


def _desktop_look(machine) -> dict:
    from sezam.vault.crud import Vault
    from sezam.vault.snapshots import discard_staged, install_staged, stage_file

    gone, holders = _only_a_removed_member_held(machine, "C")
    dev = machine.devices["C"]
    vault_dir = dev.vault.db.path.parent
    copies = sorted(vault_dir.glob("*-unsent-before-full-resync.db"))
    with closing(sqlite3.connect(f"file:{copies[-1]}?mode=ro", uri=True)) as conn:
        rows = {r[0] for t in ("nodes", "entries") for r in conn.execute(f"SELECT id FROM {t}")}
    # 'sezam restore PATH' of the newest copy, then one sync of C and a pull of A.
    dev.vault.lock()
    staging = stage_file(vault_dir, copies[-1], "the copy the full resync saved")
    try:
        install_staged(vault_dir, staging)
    finally:
        discard_staged(staging)
    restored = Vault(vault_dir)
    restored.unlock(dev.password)
    dev.vault = restored
    client = machine._new_client(restored)
    pulled = client.pull()
    pushed = client.push()
    machine._new_client(machine.devices["A"].vault).pull()
    server = {o["id"]: o for o in machine.db._storage.get("vault_objects", [])}
    return {"gone": gone, "holders": holders, "rows": rows, "pulled": pulled, "pushed": pushed,
            "on_server": {obj for obj in gone if obj in server and not server[obj].get("is_deleted")},
            "on_a": _held_by_a(machine, gone)}


def test_cs_entry_is_in_its_saved_copy_and_one_restore_brings_it_back(loopback_server):  # noqa: F811
    SecondAdminMachine.server = loopback_server
    end = _replay(DESKTOP, _desktop_look)
    gone = end["gone"]
    assert gone, "the program no longer leaves an entry of C that only a member holds"
    for obj in gone:
        # Held only by a member the server no longer knows (removed by the log).
        assert end["holders"][obj] and set(end["holders"][obj].values()) <= {None, "revoked"}, end["holders"]
    assert set(gone) <= end["rows"], "the copy C's full resync saved lacks its entry"
    assert not end["pulled"].get("rollback_warning"), end["pulled"]
    assert set(gone) <= end["on_server"] and end["on_a"] == gone, end


def _web_look(machine) -> dict:
    gone, holders = _only_a_removed_member_held(machine, WEB)
    texts = list(machine.web_downloads)
    saved = set()
    for text in texts:
        saved |= {o.get("id") for o in json.loads(text).get("objects") or []}
    back = shown = None
    if texts and not machine.web_ended:
        imported = machine.web.do("import_unsent", text=texts[0], confirm=True,
                                  takeover_password=machine._account_password())
        retried = machine.web.do("retry", confirm=True)
        back = (imported["error"], retried["error"])
        shown = set(retried["view"]["dirty"]) | set(retried["view"]["conflicts"])
    return {"gone": gone, "holders": holders, "saved": saved, "back": back, "shown": shown}


def test_the_pages_edit_is_in_its_takeover_download_and_its_import_takes_it_in_again(loopback_server):  # noqa: F811
    SecondAdminMachine.server = loopback_server
    downloads: list = []

    def look(machine):
        machine.web_downloads = downloads
        return _web_look(machine)

    end = _replay(FULL, look, downloads)
    gone = end["gone"]
    assert gone, "the program no longer leaves an edit of the page that only a member holds"
    for obj in gone:
        assert end["holders"][obj] and set(end["holders"][obj].values()) <= {None, "revoked"}, end["holders"]
    assert set(gone) <= end["saved"], "the page accepted the restored server without its edit in the download"
    # 'Import unsent changes' takes it in again: queued, or (the reseeded
    # server holds the item at another version) a conflict the page shows.
    assert end["back"] == (None, None), end["back"]
    assert set(gone) <= end["shown"], end
