"""The server shows older copies of some items, and what a device makes of them.

Moved here from a test of the old recovery after a loss (package X).
"""

from __future__ import annotations

import copy

from sezam import cli
from tests.test_integration_client_server import PASSWORD, _vault


def _row(db, object_id: str) -> dict:
    return next(o for o in db._storage["vault_objects"] if o["id"] == object_id)


def _serve(db, copies: dict) -> None:
    """The server holds these copies again (a reseed or a restore)."""
    for object_id, stale in copies.items():
        row = _row(db, object_id)
        row.clear()
        row.update(copy.deepcopy(stale))


def _value(vault, entry: str) -> str:
    return vault.read_entry(entry)["fields"][0]["value"]


def _member(url, inviter_client, tmp_path, monkeypatch, name: str):
    invitation = inviter_client.create_invitation()
    monkeypatch.setattr(cli, "_poll_for_approval", lambda *a, **k: None)
    vault = _vault(tmp_path / name, name)
    cli._server_register_and_upload(
        url, vault, PASSWORD, is_bootstrap=False, invitation_token=invitation["invitation_token"],
        genesis_hash=invitation.get("genesis_hash"),
    )
    inviter_client.approve_user(vault.db.get_meta("user_id"))
    return vault
