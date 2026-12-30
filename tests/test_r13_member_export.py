"""Review 13 (06c2adf) recommendation 5: a member's csv/bitwarden export.

The folders shared with a member sit outside the member's own tree; the root
lists them, but the count of what the export left out compared that list with
the root's own children only. Each shared folder took one off the count, so a
member's own folder that could not be decrypted was hidden by a shared one and
the export said it was complete. An export that leaves something out now
writes nothing, unless the user accepts it (--allow-incomplete).
"""

from __future__ import annotations

import pytest
from click.testing import CliRunner

from sezam import cli
from sezam.vault.crud import Vault
from sezam.vault.revocation import grant_member
from tests.test_grant_folder_access import _yes, team  # noqa: F401  (fixture)
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401
from tests.test_review_web import pytestmark  # noqa: F401


@pytest.fixture
def member(team, tmp_path, monkeypatch):  # noqa: F811
    url, _db, admin, admin_client, bob_id, folders = team
    admin_client.approve_user(bob_id)
    grant_member(admin, admin_client, bob_id, folders["Ops"], confirm_fingerprint=_yes)
    bob = Vault(tmp_path / "bob")
    bob.unlock(PASSWORD)
    _client(bob, url).pull()
    mine = bob.create_node("Mine")
    bob.create_entry(mine, "own", [{"key": "password", "value": "b-pw", "sensitive": True}])
    lock = Vault.lock
    monkeypatch.setattr(cli, "_open_vault", lambda: bob)
    monkeypatch.setattr(cli, "_unlock_vault_fresh", lambda _v: None)
    monkeypatch.setattr(Vault, "lock", lambda self: None)
    yield bob, mine
    lock(bob)


def _export(tmp_path, fmt, *extra):
    dest = tmp_path / f"member.{fmt}"
    result = CliRunner().invoke(
        cli.main, ["export", str(dest), "--format", fmt, "--confirm-plaintext", *extra]
    )
    return result, dest


@pytest.mark.parametrize("fmt", ["csv", "bitwarden"])
def test_a_member_exports_the_shared_folder_and_its_own(member, tmp_path, fmt):
    result, dest = _export(tmp_path, fmt)
    assert result.exit_code == 0, result.output
    text = dest.read_text(encoding="utf-8")
    assert "ops-pw" in text and "b-pw" in text
    assert "hr-pw" not in text  # not shared with this member


@pytest.mark.parametrize("fmt", ["csv", "bitwarden"])
def test_a_shared_folder_no_longer_hides_a_folder_left_out(member, tmp_path, fmt):
    bob, mine = member
    blob = bytearray(bob.db.fetchone("SELECT encrypted_meta FROM nodes WHERE id = ?", (mine,))[0])
    blob[-1] ^= 0xFF
    bob.db.execute("UPDATE nodes SET encrypted_meta = ? WHERE id = ?", (bytes(blob), mine))

    result, dest = _export(tmp_path, fmt)
    assert result.exit_code == 1, result.output
    assert "1 folder(s)" in result.output
    assert "Nothing was written" in result.output
    assert not dest.exists()

    result, dest = _export(tmp_path, fmt, "--allow-incomplete")
    assert result.exit_code == 0, result.output
    assert "INCOMPLETE" in result.output
    text = dest.read_text(encoding="utf-8")
    # The folder has lost its name, not its item: that opens, so it is in the file (62c4924 left it out).
    assert "ops-pw" in text and "b-pw" in text
