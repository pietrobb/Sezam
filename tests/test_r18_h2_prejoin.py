"""Review f474fc4 R18-H2: what a member keeps in the vault before joining an
organisation reaches the server.

A vault filled before the invitation kept its own root with content
(sync_pull keeps a local root that has content). The server takes no
member's top-level folder that is not personal, nor any key of a member's
that names a folder, so every push refused the root, the folder and its items
("sealed with a key this push may not add", "invalid personal DEK metadata")
while `sezam status` said the next push sends them. The data stayed on one
device.
"""

from sezam import cli
from sezam.vault.pending_states import pending_states
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401
from tests.test_team_log_desktop import team  # noqa: F401  (fixture)
from tests.legacy_org import before_s6  # noqa: F401  (fixture)


def _join_with_data(url, tmp_path, admin=None, admin_client=None):
    cli._poll_for_approval = lambda *a, **k: None
    if admin is None:
        admin = _vault(tmp_path / "admin", "admin")
        cli._server_connect_flow(url, admin, PASSWORD)
        admin_client = _client(admin, url)
    invitation = admin_client.create_invitation()
    carol = _vault(tmp_path / "carol", "carol")
    folder = carol.create_node("BeforeJoin")
    sub = carol.create_node("Inner", parent_id=folder)
    carol.create_entry(folder, "bank", [{"key": "password", "value": "pre-join", "sensitive": True}])
    carol.create_entry(sub, "mail", [{"key": "password", "value": "inner-secret", "sensitive": True}])
    cli._server_register_and_upload(
        url, carol, PASSWORD, is_bootstrap=False,
        invitation_token=invitation["invitation_token"], genesis_hash=invitation.get("genesis_hash"),
    )
    admin_client.approve_user(carol.db.get_meta("user_id"))
    return admin, admin_client, carol


def test_status_says_what_the_server_refuses(server, tmp_path, monkeypatch):
    """Whatever keeps a write refused, 'status' does not promise the push."""
    from sezam.vault import sync_pull

    monkeypatch.setattr(sync_pull, "make_prejoin_root_personal", lambda *a: False)  # as on f474fc4
    url, _ = server
    _, _, carol = _join_with_data(url, tmp_path)
    client = _client(carol, url)
    client.pull()
    assert client.push()["conflicts"]
    states = {s.key: s for s in pending_states(carol)}
    assert "sealed with a key this push may not add" in states["writes_refused"].summary
    assert "unpushed" not in states, states["unpushed"].summary


def test_data_made_before_joining_reaches_the_server(server, tmp_path):
    url, db = server
    admin, admin_client, carol = _join_with_data(url, tmp_path)
    client = _client(carol, url)
    refused = []
    for _ in range(3):
        client.pull()
        result = client.push()
        refused = [c for c in result.get("conflicts", []) if c.get("error") != "admin only"]
    assert refused == [], refused
    assert carol.db.fetchone("SELECT COUNT(*) AS n FROM outbox WHERE kind != 'audit'")["n"] == 0
    assert [s.summary for s in pending_states(carol)] == []

    # Another device of carol's account gets it back from the server.
    stored = {o["id"] for o in db._storage["vault_objects"]}
    for row in carol.db.fetchall("SELECT id FROM entries WHERE is_deleted = 0"):
        assert row["id"] in stored
    phone = _vault(tmp_path / "carol-phone", "carol")
    cli._server_connect_flow(url, phone, PASSWORD)
    assert phone.db.get_meta("user_id") == carol.db.get_meta("user_id")
    # The vault's old root is her personal root now, with all it held.
    personal = next(n for n in phone.list_nodes() if n["name"] == "Personal")
    folder = next(n for n in phone.list_nodes(personal["id"]) if n["name"] == "BeforeJoin")
    bank = next(e for e in phone.list_entries(folder["id"]) if e["name"] == "bank")
    assert phone.get_field_value(bank["id"], "password") == "pre-join"
    inner = next(n for n in phone.list_nodes(folder["id"]) if n["name"] == "Inner")
    mail = next(e for e in phone.list_entries(inner["id"]) if e["name"] == "mail")
    assert phone.get_field_value(mail["id"], "password") == "inner-secret"

    # It stays hers: the admin pulls nothing of it it can open.
    admin_client.pull()
    assert {"Personal", "BeforeJoin"}.isdisjoint(n["name"] for n in admin.list_nodes())


def test_member_of_an_old_organisation_keeps_its_folder_after_the_upgrade(before_s6, team, server, tmp_path):  # noqa: F811
    """The same after the upgrade: a member who joined an organisation an older
    server made without a team log, with a folder of their own, sends it once
    the admin founds the log."""
    from sezam.vault.team_migration import found_team_log
    from tests.test_team_log_desktop import _confirm_founder

    url, db = server
    _, admin, admin_client, _bob, _bob_client = team
    admin, admin_client, carol = _join_with_data(url, tmp_path, admin, admin_client)
    assert admin_client.team_state() is None
    found_team_log(admin, admin_client, lambda _uid, _fp: True)
    _confirm_founder(admin, carol)
    client = _client(carol, url)
    refused = []
    for _ in range(3):
        client.pull()
        result = client.push()
        refused = [c for c in result.get("conflicts", []) if c.get("error") != "admin only"]
    assert refused == [], refused
    assert [s.summary for s in pending_states(carol)] == []
    stored = {o["id"] for o in db._storage["vault_objects"]}
    for row in carol.db.fetchall("SELECT id FROM entries WHERE is_deleted = 0"):
        assert row["id"] in stored
    carol.lock()
