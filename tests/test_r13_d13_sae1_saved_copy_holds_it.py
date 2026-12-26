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

The pinned programs are the -v2 recordings: since reseed-authority a refused
full resync puts back the log the server lost, so the first recordings (A's
stale reseed undid B's removals while B's full resync was refused) no longer
fit. In the -v2 programs the operator restores the server from a backup older
than B's removal of m6 and B does not reach the restored server before the
database is lost (the window docs/ZNAME_OBMEDZENIA.md names for a removal only
an offline device holds); A grants m6 F1 there, and B reseeds the lost server
from its log.

These tests replay the pinned programs and check with their own eyes what the
narrowing relies on:
- desktop: at the end no admin device holds C's entry, m6 (removed by the
  server's log, unknown to the server) does; it is a row of C's newest saved
  copy, and 'sezam restore' of that copy (stage and install) brings it back
  to the server and to A in one step (saved_copy, F3);
- web: the page's own edit that only m6 still holds is in the file the page
  downloaded when the user accepted the restored server, and importing that
  file ('Import unsent changes') takes it in again. In the -v2 program the
  reseeded server holds the item at the import's base version, so Retry sends
  it: the server and the page hold the page's edit, and A has it after one
  pull. (In the first recording the reseeded server held it at another
  version and the page showed it as a conflict; that outcome is no longer
  what this program reaches, and the stronger one is required instead.)

Finding of the -v2 programs (pin-reconcile review 1, B1), closed by R13
removed-holds-key: B removed m6 before m6 had any folder (that removal
re-keyed nothing), A then granted m6 F1 on the server restored from the older
backup, and B's reseed put back a log with the removal but without the grant.
A's full resync dropped the lost envelope without a trace, so nothing re-keyed
F1 and m6, removed by the server's log (status None), held the key of live F1
objects. The full resync now notes the key of every envelope the server lost
and queues a member the log removed for the re-key, which A's next push sends
(src/sezam/vault/lost_grant_keys.py); _check_members asserts "a removed member
holds no key to anything live" for status None too, and the test below that
was a strict xfail passes.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing

import pytest
from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from sezam.crypto.aead import parse_envelope
from sezam.models import bytes_to_ulid
from tests import property_seeds
from tests.test_sync_state_machine import WEB, SecondAdminMachine, loopback_server, snapshot  # noqa: F401

DESKTOP = "SecondAdminMachine-r13-d13-sae1-min-full-resync-exports-what-only-a-removed-member-held-v2"
FULL = "SecondAdminMachine-r13-d13-sae1-full-resync-exports-what-only-a-removed-member-held-v2"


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
    back = shown = page = None
    if texts and not machine.web_ended:
        imported = machine.web.do("import_unsent", text=texts[0], confirm=True,
                                  takeover_password=machine._account_password())
        retried = machine.web.do("retry", confirm=True)
        # R13 i16: Retry names each imported conflict (it is queued now); the
        # rest of the file went out.
        named = [line for line in (retried["error"] or "").splitlines()
                 if not any(line.startswith(f'Sync conflict: "{obj}"') for obj in imported["view"]["conflicts"])]
        back = (imported["error"], named, set(imported["view"]["conflicts"]) & set(gone))
        shown = set(retried["view"]["dirty"]) | set(retried["view"]["conflicts"])
        page = {obj: machine._web_snap(retried["view"]).get(obj) for obj in gone}
    machine._new_client(machine.devices["A"].vault).pull()
    server = {o["id"]: o for o in machine.db._storage.get("vault_objects", [])}
    return {"gone": gone, "holders": holders, "saved": saved, "back": back, "shown": shown, "page": page,
            "on_server": {obj for obj in gone if obj in server and not server[obj].get("is_deleted")},
            "on_a": _held_by_a(machine, gone)}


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
    # 'Import unsent changes' takes it in again; the reseeded server holds
    # the item at the import's base version, so Retry sends it: nothing of it
    # stays queued or in conflict, the page shows its edit, and the server
    # and A (after one pull) hold it.
    assert end["back"] == (None, [], set()), end["back"]
    assert not set(gone) & end["shown"], end
    assert end["page"] == gone and set(gone) <= end["on_server"] and end["on_a"] == gone, end


def _removed_members_keys(machine) -> dict:
    """Every member the server's log removed (unknown to the server, status
    None, or revoked): its status, its live envelopes and the live objects
    under a content key it holds (the computation of _check_members's
    'revoked member ... holds the key of live objects')."""
    live = [o for o in machine.db._storage.get("vault_objects", []) if not o.get("is_deleted")]
    content_dek: dict[str, str] = {}
    for obj in live:
        if obj["object_type"] in ("node", "entry") and obj.get("parent_ref") is not None:
            payload = bytes(obj["payload"])
            if obj["object_type"] == "entry":
                payload = payload[4:4 + int.from_bytes(payload[:4], "big")]
            content_dek[obj["id"]] = bytes_to_ulid(parse_envelope(payload).dek_id)
    by_the_log = machine._removed_by_the_log(machine._server_log())
    out = {}
    for user_id, member in sorted(machine.members.items()):
        status = machine._member_status(user_id)
        if user_id not in by_the_log and not (user_id in machine.revoked and status == "revoked"):
            continue
        out[member.name] = {
            "status": status, "by_the_log": user_id in by_the_log, "in_revoked": user_id in machine.revoked,
            "envelopes": sorted(o["id"] for o in live if o["object_type"] == "envelope"
                                and o.get("target_user_id") == user_id),
            "exposed": sorted(o for o, dek in content_dek.items()
                              if dek in machine.member_deks[user_id] and o not in machine.forged_by_made_up)}
    return out


@pytest.mark.parametrize("name", [DESKTOP, FULL], ids=["min", "full"])
def test_m6_ends_removed_by_the_servers_log_with_no_live_envelope(loopback_server, name):  # noqa: F811
    """The setting of the open finding below, checked outside the xfail so a
    replay that no longer reaches it cannot pass as the expected failure."""
    SecondAdminMachine.server = loopback_server
    removed = _replay(name, _removed_members_keys)
    assert "m6" in removed, removed
    assert removed["m6"]["status"] is None and removed["m6"]["by_the_log"] and removed["m6"]["in_revoked"], removed
    assert not removed["m6"]["envelopes"], removed


@pytest.mark.parametrize("name", [DESKTOP, FULL], ids=["min", "full"])
def test_no_member_the_log_removed_holds_the_key_of_a_live_object(loopback_server, name):  # noqa: F811
    SecondAdminMachine.server = loopback_server
    removed = _replay(name, _removed_members_keys)
    assert removed, "the program no longer ends with a member the server's log removed"
    exposed = {m: r["exposed"] for m, r in removed.items() if r["exposed"]}
    assert not exposed, f"a member the server's log removed holds the key of live objects: {exposed}"


def test_the_oracle_names_a_removed_member_the_server_does_not_know_holding_a_key(loopback_server, monkeypatch):  # noqa: F811
    """Attack on the oracle's strengthening (_check_members, status None):
    with the full resync noting nothing for the envelopes the server lost,
    the settle of the shorter pin fails on m6 holding F1's key."""
    from sezam.vault import lost_grant_keys

    monkeypatch.setattr(lost_grant_keys, "note_dropped_envelopes", lambda *_args: None)
    monkeypatch.setattr(lost_grant_keys, "queue_removed_holders", lambda *_args: None)
    SecondAdminMachine.server = loopback_server
    with pytest.raises(AssertionError, match=r"removed member m6 \(unknown to the server\) holds the key of live"):
        _replay(DESKTOP, lambda _machine: None)
