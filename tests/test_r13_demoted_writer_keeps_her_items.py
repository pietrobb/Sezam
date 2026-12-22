"""phone-demote (web-p7 review 6, N2): a member made a reader of a team
folder kept what she wrote there only on the devices that had judged it
before.

Alice (Fin write) makes folder S2 in Fin and item x2 in it; then the admin
makes her a reader of Fin. Nothing is forged. The log marks Fin stale (it
waits for the re-key of the downgrade), and the core's pulled-copy rule
asked only today's access: Alice may not write in Fin, so S2 and x2 were
refused by every device that judged them again:

- Alice's phone judges every held copy again on each load: S2 and x2 went
  from its view at the next pull, and a full resync did not bring them back
  (5 nodes / 2 items -> 4 / 1); her desktop still read x2;
- the admin's desktop dropped x2 at a full resync; its push then made the
  downgrade's re-key without S2 and x2, which stayed on Fin's old key, so
  every device that judged them from then on refused them for good;
- the page, logged in after the demotion, never showed them.

The log now keeps the writers lowered while a folder's key is current
(``former_writers``, as ``former_admins``): what they sealed with that key is
a pulled copy written while they could, until the next key. A new write of
theirs is still refused (the push rule), and a member who only ever read the
folder is no such writer.
"""

from __future__ import annotations

import copy

from sezam import cli
from sezam.crypto.aead import encrypt_dek_wrap
from sezam.models import ulid_to_bytes
from sezam.vault.revocation import grant_member, push_with_queued_revocations
from tests.phone_device import PhoneDevice
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_r13_web_rebase_over_a_forged_move import _forge, _key_of
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review_web import pytestmark  # noqa: F401
from tests.web_tab import WebTab


def _team(url, tmp_path):
    """The admin's Fin, Alice writes there and Carol reads; Alice's S2 and x2."""
    laptop = _vault(tmp_path / "laptop", "admin")
    fin = laptop.create_node("Fin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    alice_id, alice = _logged_member(url, tmp_path, laptop, "alice", keep=True)
    carol_id, carol = _logged_member(url, tmp_path, laptop, "carol", keep=True)
    _share_with_logged_member(url, laptop, alice_id, fin, "write")
    _share_with_logged_member(url, laptop, carol_id, fin, "read")
    _client(alice, url).pull()
    s2 = alice.create_node("S2", parent_id=fin)
    x2 = alice.create_entry(s2, "x2", [{"key": "password", "value": "a1", "sensitive": True}])
    accepted = {a["id"] for a in _client(alice, url).push()["accepted"]}
    assert {s2, x2} <= accepted, accepted
    return {"laptop": laptop, "alice": alice, "alice_id": alice_id, "carol": carol, "carol_id": carol_id,
            "fin": fin, "s2": s2, "x2": x2}


def _make_reader(t, url):
    laptop = t["laptop"]
    grant_member(laptop, _client(laptop, url), t["alice_id"], t["fin"], "read", confirm_fingerprint=lambda fp: True)


def _root_key_for(db, t, url, member):
    """The admin's root key for `member` (tests/test_team_log_phone.py): the
    phone walks a write's folders up to the root, and Fin hangs below it."""
    laptop = t["laptop"]
    root_key, raw_key = laptop.dek_mgr.get_dek_for_node(laptop.db.get_meta("root_node_id"))
    root_row = _server_object(db, root_key)
    payload = encrypt_dek_wrap(raw_key, member.dek_mgr._kek, ulid_to_bytes(member.dek_mgr.kek_dek_id),
                               ulid_to_bytes(root_key), version=root_row["version"])
    signed = _client(laptop, url)._make_sync_object(root_key, "dek", payload, version=root_row["version"])
    root_row.update(payload=payload, payload_hash=signed["payload_hash"],
                    client_signature=bytes.fromhex(signed["signature"]))


def _value(vault, oid):
    try:
        return vault.get_field_value(oid, "password")
    except Exception as err:  # noqa: BLE001  (refused or not held)
        return f"<{type(err).__name__}>"


def test_the_phone_keeps_showing_what_she_wrote_before_she_was_made_a_reader(server, tmp_path):  # noqa: F811
    """Red on 94d4098: S2 and x2 went from the phone's view at the pull after
    the demotion, and its full resync did not bring them back."""
    url, db = server
    t = _team(url, tmp_path)
    _root_key_for(db, t, url, t["alice"])
    phone = PhoneDevice(url, tmp_path / "phone")
    try:
        assert phone.do("connect", username="alice", password=PASSWORD)["error"] is None
        before = phone.do("pull")
        assert before["error"] is None and t["s2"] in {n["id"] for n in before["view"]["nodes"]}, before
        assert t["x2"] in {e["id"] for e in before["view"]["entries"]}, before
        _make_reader(t, url)
        for step in ("pull", "full_resync"):
            _shown_on_the_phone(phone.do(step), t, step)
    finally:
        phone.close()
    assert _value(t["alice"], t["x2"]) == "a1"


def test_a_phone_she_connects_after_she_was_made_a_reader_shows_it(server, tmp_path):  # noqa: F811
    """Red on 94d4098: before the downgrade's re-key her envelope of Fin's key
    still says write, which the log refused (it says read), so a phone that
    had not opened the key yet read nothing in Fin."""
    url, db = server
    t = _team(url, tmp_path)
    _root_key_for(db, t, url, t["alice"])
    _make_reader(t, url)
    phone = PhoneDevice(url, tmp_path / "phone")
    try:
        assert phone.do("connect", username="alice", password=PASSWORD)["error"] is None
        _shown_on_the_phone(phone.do("pull"), t, "pull")
    finally:
        phone.close()


def _shown_on_the_phone(r, t, step):
    assert r["error"] is None, (step, r)
    view = r["view"]
    assert t["s2"] in {n["id"] for n in view["nodes"]}, (step, view["nodes"])
    assert [e.get("value") for e in view["entries"] if e["id"] == t["x2"]] == ["a1"], (step, view["entries"])
    assert not view["dirty"] and not view["conflicts"], (step, view)


def test_the_admins_full_resync_keeps_it_and_the_rekey_seals_it_again(server, tmp_path):  # noqa: F811
    """Red on 94d4098: the admin's full resync dropped x2; the downgrade's
    re-key then left S2 and x2 on Fin's old key, refused by every device
    that judged them after it (Carol's full resync)."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    desk = _client(laptop, url)
    desk.pull()
    _make_reader(t, url)
    desk.full_resync(confirmed=True)
    assert _value(laptop, t["x2"]) == "a1"
    # Alice's new desktop, before the re-key: her envelope says write.
    second = _vault(tmp_path / "alice2", "alice")
    cli._server_connect_flow(url, second, PASSWORD)
    assert _value(second, t["x2"]) == "a1"
    second.lock()
    old_key = _key_of(laptop, t["fin"])
    push_with_queued_revocations(laptop, desk)
    assert _key_of(laptop, t["fin"]) != old_key, "the downgrade's re-key was not made"
    admin_id = laptop.db.get_meta("user_id")
    for oid in (t["s2"], t["x2"]):
        row = _server_object(db, oid)
        assert row["signature_user_id"] == admin_id and row["version"] == 2, row
    # Carol (Fin read), from the server's copies alone.
    _client(t["carol"], url).full_resync(confirmed=True)
    assert _value(t["carol"], t["x2"]) == "a1"
    # Alice still reads them, on her desktop's full resync too.
    alice = _client(t["alice"], url)
    alice.full_resync(confirmed=True)
    assert _value(t["alice"], t["x2"]) == "a1"


def test_the_page_shows_what_she_wrote_before_she_was_made_a_reader(server, tmp_path):  # noqa: F811
    """Red on 94d4098: the page, logged in after the demotion, did not show
    S2 and x2 (Alice's, Carol's); Alice's could not open Fin's key either."""
    url, db = server
    t = _team(url, tmp_path)
    _root_key_for(db, t, url, t["alice"])
    _make_reader(t, url)
    for who in ("alice", "carol"):
        tab = WebTab(url, tmp_path / f"{who}.log")
        try:
            assert tab.do("login", username=who, password=PASSWORD)["error"] is None
            view = tab.do("refresh")["view"]
            assert t["s2"] in {n["id"] for n in view["nodes"]}, (who, view["nodes"])
            entry = next((e for e in view["entries"] if e["id"] == t["x2"]), None)
            assert entry is not None and not entry["undecryptable"], (who, view["entries"])
        finally:
            tab.kill()


def test_a_reader_made_from_a_writer_still_writes_nothing_new(server, tmp_path):  # noqa: F811
    """Guard: the demoted member's new item in her folder is refused (the
    server's push rule; her copy stays queued), and once Fin has its next key
    a copy she signs under it, served by the server, is refused by the
    admin's pull: the exception ends with the key it was made under."""
    url, db = server
    t = _team(url, tmp_path)
    laptop, alice = t["laptop"], t["alice"]
    desk = _client(laptop, url)
    desk.pull()
    _make_reader(t, url)
    mine = _client(alice, url)
    mine.pull()
    try:
        z = alice.create_entry(t["s2"], "z", [{"key": "password", "value": "after", "sensitive": True}])
    except Exception:  # noqa: BLE001  (refused before it is queued: just as good)
        z = None
    if z is not None:
        result = mine.push()
        assert z not in {a["id"] for a in result["accepted"]}, result
        assert not any(o["id"] == z for o in db._storage["vault_objects"])
    push_with_queued_revocations(laptop, desk)
    new_dek = _key_of(laptop, t["fin"])
    new_key = bytes(laptop.dek_mgr.unlock_dek(new_dek))
    row = copy.deepcopy(_server_object(db, t["x2"]))
    _forge(db, alice, t["alice_id"], row, new_key, new_key, new_dek, t["s2"])
    pulled = desk.pull()
    assert pulled.get("skipped", 0) >= 1, pulled
    assert laptop.db.fetchone("SELECT version FROM entries WHERE id = ?", (t["x2"],))[0] == row["version"]


def test_a_member_who_only_read_the_folder_is_no_former_writer(server, tmp_path):  # noqa: F811
    """Guard: Carol (Fin read) signs x2 one version up under Fin's key while
    Fin waits for the downgrade's re-key; the admin's pull refuses it."""
    url, db = server
    t = _team(url, tmp_path)
    laptop = t["laptop"]
    desk = _client(laptop, url)
    desk.pull()
    _make_reader(t, url)
    dek = _key_of(laptop, t["fin"])
    key = bytes(laptop.dek_mgr.unlock_dek(dek))
    row = copy.deepcopy(_server_object(db, t["x2"]))
    _forge(db, t["carol"], t["carol_id"], row, key, key, dek, t["s2"])
    pulled = desk.pull()
    assert pulled.get("skipped", 0) >= 1, pulled
    assert laptop.db.fetchone("SELECT version FROM entries WHERE id = ?", (t["x2"],))[0] == row["version"]
    assert _value(laptop, t["x2"]) == "a1"
