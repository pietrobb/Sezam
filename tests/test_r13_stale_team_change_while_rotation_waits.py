"""R13 (d9-sa91, SecondAdminMachine): a queued team change the log can never take
stops no change of the own keys.

In the run the device's own rotation waited behind such a change for good:
every push raised "The queued team changes were refused again and again".
Since step 3.1 the keys change on the server in one request and wait nowhere,
but not while a team change of this device waits; one that can never go out
is set aside first and said so.

Here a member this device queued for the team log is added and removed on
another device before the queue goes out.
"""

from __future__ import annotations

import urllib.error

import pytest

from sezam import cli, teamlog
from sezam.crypto.keys import generate_keypair
from sezam.vault import pending_states, revocation
from sezam.vault.crud import Vault
from sezam.vault.team_log_state import keep_identity_continuation
from sezam.vault.team_migration import add_member
from tests.key_changes import change_keys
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


def _queued_and_outdated(url, db, tmp_path):
    """Two devices of the admin; the second queued a member the first added and removed since."""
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
    phone = _client(other, url)
    phone.pull()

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
    return laptop, other, phone, second


def test_a_change_the_log_can_never_take_does_not_stop_the_own_keys_change(server, tmp_path):  # noqa: F811
    url, db = server
    laptop, other, phone, second = _queued_and_outdated(url, db, tmp_path)
    admin, old_key = other.db.get_meta("user_id"), other.keypair.signing_pk.hex()

    note = other.create_entry(other.create_node("Private"), "written while the queue waited",
                              [{"key": "password", "value": "s3cret", "sensitive": True}])
    # 'sezam rotate-identity' takes no team change along that waits; this one
    # can never go out, so it stops nothing.
    change_keys(other, PASSWORD, PASSWORD, rotate_identity=True)
    phone = _client(other, url)
    result = revocation.push_with_queued_revocations(other, phone)
    assert not [c for c in result.get("conflicts") or [] if c.get("error")], result

    aside = phone.set_aside_team_changes()
    assert [item["change"][0] for item in aside] == ["member.add"], aside
    assert "removed_meanwhile" in aside[0]["reason"], aside
    assert not phone.pending_team_changes()
    assert any(s.key == "team_changes_set_aside" for s in pending_states.pending_states(other))
    # The new keys and the user's write behind the queue went out.
    state = _server_log(db)
    assert state.members[admin].signing_pk == other.keypair.signing_pk.hex() != old_key
    assert not state.members[second].active  # the stale member.add did not go out
    assert any(obj["id"] == note and not obj.get("is_deleted") for obj in db._storage["vault_objects"])
    # The way out the pending state names: the change the log can never take is dropped.
    kept, dropped = phone.retry_set_aside_team_changes()
    assert kept == 0 and [item["change"][0] for item in dropped] == ["member.add"]
    assert not phone.set_aside_team_changes() and not phone.pending_team_changes()
    for vault in (laptop, other):
        vault.lock()


def test_nor_the_queue_while_the_log_names_the_key_before(server, tmp_path):  # noqa: F811
    """A device that took the account's new keys over before the log named them
    keeps the old ones (IDENTITY_CONTINUATION_META) and builds with them: its
    queue is judged with them too, not left for the builder to refuse."""
    url, db = server
    laptop, other, phone, _second = _queued_and_outdated(url, db, tmp_path)
    old, phone._keypair = phone._keypair, generate_keypair()
    keep_identity_continuation(other.db, phone._dek_mgr._kek, other.db.get_meta("user_id"), bytes(old.serialize_private()))

    phone.flush_team_log()  # raised "The queued team changes were refused again and again"

    assert [item["change"][0] for item in phone.set_aside_team_changes()] == ["member.add"]
    assert not phone.pending_team_changes()
    for vault in (laptop, other):
        vault.lock()
