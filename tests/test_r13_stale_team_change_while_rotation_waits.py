"""R13 (d9-sa91, SecondAdminMachine): a queued team change the log can never take
is set aside also while this device's own identity rotation waits.

In the run the server lost its database after device C's identity rotation and
re-key had landed; another device of the account reseeded it and re-keyed the
folders again. C followed the server's log from the fork, queued its two lost
folder.key changes again and sent its rotation again. Every push of C then
raised "The queued team changes were refused again and again": the device's
own builder refused them (folder_key_moved), but nothing set them aside,
because while the log names another key of the account than the one held,
the queue was judged by nobody (R15, goal #429) - though C held that key (the
old one of its waiting rotation) and built its records with it. The rotation
and every write of the user waited behind the queue for good.

The same without a lost server: a member this device queued for the team log
is added and removed on another device before the queue goes out.
"""

from __future__ import annotations

import urllib.error

import pytest

from sezam import cli, teamlog
from sezam.vault import pending_states, revocation
from sezam.vault.team_migration import add_member
from sezam.vault.crud import Vault
from tests.test_integration_client_server import PARAMS, PASSWORD, _client, _vault, server  # noqa: F401


def _approved_account(url, path, admin_client, name: str) -> str:
    invitation = admin_client.create_invitation()
    vault = Vault.create(path, PASSWORD, PARAMS)
    vault.db.set_meta("username", name)
    poll = cli._poll_for_approval
    cli._poll_for_approval = lambda *a, **k: None
    try:
        cli._server_register_and_upload(
            url, vault, PASSWORD, is_bootstrap=False,
            invitation_token=invitation["invitation_token"], genesis_hash=invitation.get("genesis_hash"),
        )
    finally:
        cli._poll_for_approval = poll
    user_id = vault.db.get_meta("user_id")
    vault.lock()
    admin_client.approve_user(user_id=user_id)
    return user_id


def _server_log(db) -> teamlog.TeamState:
    rows = sorted(db._storage["team_log"], key=lambda r: r["seq"])
    return teamlog.replay([{"body": r["body"], "sig": r["sig"]} for r in rows])


def test_a_change_the_log_can_never_take_is_set_aside_while_the_own_rotation_waits(server, tmp_path):  # noqa: F811
    url, db = server
    confirm = lambda _fingerprint: True  # noqa: E731
    laptop = _vault(tmp_path / "laptop", "admin")
    team = laptop.create_node("Team")
    cli._server_connect_flow(url, laptop, PASSWORD)
    desk = _client(laptop, url)
    first = _approved_account(url, tmp_path / "m1", desk, "m1")
    revocation.grant_member(laptop, desk, first, team, "read", confirm_fingerprint=confirm)  # founds the log
    desk.push()
    second = _approved_account(url, tmp_path / "m2", desk, "m2")  # approved, not in the log yet

    other = _vault(tmp_path / "other", "admin")
    cli._server_connect_flow(url, other, PASSWORD)
    admin = other.db.get_meta("user_id")

    # 'sezam rotate-identity' on the second device; its push does not reach the server.
    phone = _client(other, url)
    phone.prepare_key_change()
    old_key = other.keypair.signing_pk.hex()
    proof = other.change_password(PASSWORD, PASSWORD, rotate_identity=True)
    proof[:] = b"\x00" * len(proof)
    phone = _client(other, url)
    assert phone.has_pending_key_change() and other.keypair.signing_pk.hex() != old_key
    assert phone.team_state().members[admin].signing_pk == old_key  # the log names the old key until it lands

    # 'sezam team-log add-member' there: the record is built, the request is lost.
    real = phone._request

    def offline(method, path, *args, **kwargs):
        if method == "POST" and path.startswith("/api/team-log"):
            raise urllib.error.URLError("network down (injected)")
        return real(method, path, *args, **kwargs)

    phone._request = offline
    with pytest.raises(urllib.error.URLError):
        add_member(other, phone, second, confirm)
    phone._request = real
    assert [kind for kind, _ in phone.pending_team_changes()] == ["member.add"]

    # Meanwhile the first device adds the member and removes them again.
    desk.pull()
    add_member(laptop, desk, second, confirm)
    revocation.revoke_member(laptop, desk, second)
    assert not _server_log(db).members[second].active

    note = other.create_entry(other.create_node("Private"), "written while the queue waited",
                              [{"key": "password", "value": "s3cret", "sensitive": True}])
    # 'sezam push': raised "The queued team changes were refused again and again" on every try.
    result = revocation.push_with_queued_revocations(other, phone)
    assert not [c for c in result.get("conflicts") or [] if c.get("error")], result

    aside = phone.set_aside_team_changes()
    assert [item["change"][0] for item in aside] == ["member.add"], aside
    assert "removed_meanwhile" in aside[0]["reason"], aside
    assert not phone.pending_team_changes()
    assert any(s.key == "team_changes_set_aside" for s in pending_states.pending_states(other))
    # The rotation and the user's write behind the queue went out.
    assert not phone.has_pending_key_change()
    state = _server_log(db)
    assert state.members[admin].signing_pk == other.keypair.signing_pk.hex()
    assert not state.members[second].active  # the stale member.add did not go out
    assert any(obj["id"] == note and not obj.get("is_deleted") for obj in db._storage["vault_objects"])
    # The way out the pending state names: the change the log can never take is dropped.
    kept, dropped = phone.retry_set_aside_team_changes()
    assert kept == 0 and [item["change"][0] for item in dropped] == ["member.add"]
    assert not phone.set_aside_team_changes() and not phone.pending_team_changes()
    for vault in (laptop, other):
        vault.lock()
