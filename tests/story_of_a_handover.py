"""The founder shares a folder with Dave and Carol, and Dave becomes the admin.

``Story`` tells it step by step; its tests lose the server, remove the founder,
or put a folder where he left it. Moved here from a file that goes with the old
recovery after a loss (package X).
"""

from __future__ import annotations

import copy

from sezam import cli
from sezam.vault import revocation
from sezam.vault.team_migration import hand_over_admin
from tests.restored_team import _join, _pw, _wipe, _yes
from tests.test_integration_client_server import PASSWORD, _client, _vault
from tests.test_team_log_desktop import _confirm_founder, _forget_server_cache

ADMINS = "for the admin alone"


class Story:
    """The founder shares a folder with Dave and Carol, everyone writes in it,
    and the founder makes Dave the admin."""

    def __init__(self, server, tmp_path, monkeypatch):
        self.url, self.db = server
        self.tmp_path, self.monkeypatch = tmp_path, monkeypatch
        self.items: dict[str, str] = {}
        self.founder = _vault(tmp_path / "founder", "founder")
        self.founder.create_node("The founder's own")
        cli._server_connect_flow(self.url, self.founder, PASSWORD)
        self.founder_id = self.founder.db.get_meta("user_id")
        self.before_dave = copy.deepcopy(self.db._storage)
        client = self.client(self.founder)
        self.dave_id, self.dave = self.join(client, "dave")
        self.carol_id, self.carol = self.join(client, "carol")
        client.push()
        self.shared = self.founder.create_node("Shared")
        # A folder in it from before it was shared: a key of its own, not given to the members.
        self.inner = self.founder.create_node("Inner", self.shared)
        for member in (self.dave_id, self.carol_id):
            self.grant(self.founder, member, self.shared)
        self.add(self.founder, self.shared, "of the founder")
        self.sub = self.founder.create_node("Sub", self.shared)
        self.add(self.founder, self.sub, "deep")
        self.add(self.founder, self.inner, ADMINS)
        self.sync(self.dave, self.carol)
        self.add(self.carol, self.shared, "of Carol")
        self.sync(self.founder, self.dave)

    def join(self, client, name):
        user_id, vault = _join(self.url, client, self.tmp_path, self.monkeypatch, name)
        client.append_team_log([("member.add", {
            "user_id": user_id, "signing_pk": bytes(vault.keypair.signing_pk).hex(),
            "encryption_pk": bytes(vault.keypair.encryption_pk).hex(), "role": "member"})])
        _confirm_founder(self.founder, vault)
        return user_id, vault

    def client(self, vault):
        return _client(vault, self.url)

    def grant(self, admin, user_id, folder) -> None:
        revocation.grant_member(admin, self.client(admin), user_id, folder, "write", confirm_fingerprint=_yes)

    def add(self, vault, folder: str, name: str) -> None:
        self.items[name] = vault.create_entry(folder, name, _pw(name))
        assert self.client(vault).push()["conflicts"] == []

    def sync(self, *vaults) -> None:
        for vault in vaults:
            client = self.client(vault)
            client.pull()
            revocation.push_with_queued_revocations(vault, client)

    def hand_over(self) -> None:
        hand_over_admin(self.founder, self.client(self.founder), self.dave_id, _yes)

    def dave_leads(self, removed: bool) -> None:
        self.hand_over()
        self.sync(self.dave)
        own = self.dave.create_node("Dave's")
        self.grant(self.dave, self.carol_id, own)
        self.add(self.dave, own, "of Dave")
        if removed:
            revocation.revoke_member(self.dave, self.client(self.dave), self.founder_id)
        self.sync(self.dave, self.carol)

    def lose_the_server(self) -> None:
        _wipe(self.db)
        _forget_server_cache()

    def reseed(self) -> None:
        from sezam.vault.reseed import reseed_server  # goes in D2 of package X, and this method with it

        assert reseed_server(self.dave, self.url, PASSWORD)["conflicts"] == []

    def resync(self, vault) -> dict:
        return self.client(vault).full_resync(confirmed=True)

    def on_server(self) -> set[str]:
        live = {o["id"] for o in self.db._storage["vault_objects"] if not o["is_deleted"]}
        return {name for name, item in self.items.items() if item in live}

    def reads(self, vault) -> bool:
        """Everything the log lets the account read."""
        return all(vault.get_field_value(item, "password") == name for name, item in self.items.items()
                   if name != ADMINS or vault is not self.carol)

    def account(self, user_id) -> dict | None:
        return next((row for row in self.db._storage["users"] if row["id"] == user_id), None)

    def log(self) -> list[str]:
        return [row["hash"] for row in sorted(self.db._storage["team_log"], key=lambda row: row["seq"])]
