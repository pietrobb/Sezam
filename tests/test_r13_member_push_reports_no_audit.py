"""R13 small-ends 4: a member's desktop reports no conflict for its audit records.

The server takes audit records from an admin only. A member's desktop writes
one for each item it makes (one, too, for what it held before it joined) and
sent them all with every push; each came back as a conflict: "Push: 1
accepted, 7 conflicts ... Run 'sezam pull', then 'sezam conflicts'", where
there was nothing to choose.
"""

from __future__ import annotations

from sezam import cli
from sezam.vault import outbox
from sezam.vault.revocation import grant_member
from sezam.vault.team_migration import add_member, hand_over_admin
from tests.test_integration_client_server import (  # noqa: F401
    PASSWORD, _client, _logged_member, _vault, server,
)
from tests.test_org_recovery_registration_check import _cli

F = [{"key": "password", "value": "v", "sensitive": True}]


def _audits(db):
    return {o["id"] for o in db._storage["vault_objects"] if o["object_type"] == "audit"}


def _queued(vault):
    return {object_id for object_id, _body in outbox.items(vault.db, outbox.AUDIT)}


def test_a_laptop_filled_before_it_joins_and_a_member_at_work_report_no_conflict(server, tmp_path, monkeypatch):  # noqa: F811
    url, _db = server
    admin = _vault(tmp_path / "admin", "admin")
    fin = admin.create_node("Fin")
    cli._server_connect_flow(url, admin, PASSWORD)
    invitation = _client(admin, url).create_invitation()

    alice = _vault(tmp_path / "alice", "alice")
    old = alice.create_entry(alice.create_node("Old"), "old", F)

    def closed(*_a, **_k):
        raise KeyboardInterrupt  # Ctrl+C while it waits for the approval

    monkeypatch.setattr(cli, "_poll_for_approval", closed)
    try:
        cli._server_register_and_upload(url, alice, PASSWORD, is_bootstrap=False,
                                        invitation_token=invitation["invitation_token"],
                                        genesis_hash=invitation["genesis_hash"])
    except KeyboardInterrupt:
        pass
    alice_id = alice.db.get_meta("user_id")
    _client(admin, url).approve_user(alice_id)
    add_member(admin, _client(admin, url), alice_id, lambda fp: True)
    grant_member(admin, _client(admin, url), alice_id, fin, "write", confirm_fingerprint=lambda _: True)

    client = _client(alice, url)
    client.pull()
    pushed = client.push()
    assert pushed["conflicts"] == [] and old in {a["id"] for a in pushed["accepted"]}
    new = alice.create_entry(fin, "new", F)
    pushed = client.push()
    assert pushed["conflicts"] == [] and new in {a["id"] for a in pushed["accepted"]}
    assert client.push()["conflicts"] == []
    admin.lock()
    alice.lock()

    out = _cli(tmp_path / "alice", monkeypatch, ["push"])
    assert "0 conflicts" in out.output and "Run 'sezam pull'" not in out.output, out.output


def test_what_a_member_wrote_goes_once_the_log_makes_it_an_admin(server, tmp_path):  # noqa: F811
    """The records stay queued: what it writes as an admin names them as parents."""
    url, db = server
    admin = _vault(tmp_path / "admin", "admin")
    cli._server_connect_flow(url, admin, PASSWORD)
    bob_id, bob = _logged_member(url, tmp_path, admin, "bob", keep=True)
    client = _client(bob, url)
    client.pull()
    bob.create_entry(bob.db.get_meta("root_node_id"), "mine", F)
    assert client.push()["conflicts"] == []
    waits = _queued(bob)
    assert waits and not waits & _audits(db)

    hand_over_admin(admin, _client(admin, url), bob_id, lambda fp: True)
    _client(admin, url).push()
    client = _client(bob, url)
    client.pull()
    assert client.push()["conflicts"] == []
    assert waits <= _audits(db) and not _queued(bob)
    # A new device of his takes the whole history.
    other = _vault(tmp_path / "other", "bob")
    cli._server_connect_flow(url, other, PASSWORD)
    assert waits <= {r["id"] for r in other.db.fetchall("SELECT id FROM audit_log")}


def test_an_admin_that_waits_for_the_team_log_is_still_told(server, tmp_path, monkeypatch):  # noqa: F811
    """R18-M3: without a team log the server takes nobody as the admin; that refusal has a way out and is said."""
    from tests.legacy_org import allow_members_without_log
    from tests.test_revoke_unseen_grant_sm23 import invite_bob

    url, _db = server
    admin = _vault(tmp_path / "admin", "admin")
    cli._server_connect_flow(url, admin, PASSWORD)
    client = _client(admin, url)
    allow_members_without_log(monkeypatch)
    invite_bob(url, client, tmp_path, monkeypatch)
    monkeypatch.undo()
    admin.create_entry(admin.create_node("N"), "x", F)
    told = {c["id"]: c["code"] for c in client.push()["conflicts"]}
    assert _queued(admin) and {told.get(i) for i in _queued(admin)} == {"team_log_required"}


def test_only_the_refusal_of_an_audit_record_is_left_out(tmp_path):
    """What the server says of anything else, or for another reason, stays; another account's record goes once."""
    vault = _vault(tmp_path / "v", "alice")
    vault.create_node("N")
    mine = _queued(vault).pop()  # (a new audit record queues itself)
    vault.db.execute(
        "INSERT INTO audit_log SELECT 'THEIRS', actor_id || 'x', action, encrypted_details, parent_ids, timestamp, "
        "signature FROM audit_log WHERE id = ?", (mine,))
    sent = {i: {"id": i, "object_type": "audit"} for i in (mine, "THEIRS", "FULL")}
    sent["KEY"] = {"id": "KEY", "object_type": "dek_archive"}
    refused = [{"id": i, "error": "admin only"} for i in (mine, "THEIRS", "KEY")] + [{"id": "FULL", "error": "too large"}]
    resp = outbox.audit_for_an_admin(vault.db, vault.db.get_meta("user_id"), sent, {"accepted": [], "conflicts": refused})
    assert resp == {"accepted": [], "conflicts": refused[2:]}
    assert mine in _queued(vault) and "THEIRS" not in _queued(vault)
