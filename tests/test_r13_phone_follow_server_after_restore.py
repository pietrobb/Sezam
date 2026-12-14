"""Review 2 of d14-tl, the phone against a real server
(mobile/test/r13_phone_follow_server_test.dart): a member of a third account
whose device is the phone pulled the admin's hand-over to Dave; the server
was restored from a backup without it, and the admin's other device, which
never saw it, handed the role to Bob on the restored log, for good. The
phone refused the server's log: a lost change of another account "follows
once its author makes that change again", which the author never does. On
9bf5bc4 it waited for good (x1). Now the refusal names "Nasledovať denník
servera" (Settings) with the admins at the server's head; the author's
fingerprint gives nothing up, the head admin's follows and the phone syncs.
"""
from __future__ import annotations

import copy

from sezam import cli
from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import (  # noqa: F401
    PASSWORD, _client, _logged_member, _vault, server,
)


def _handed_away_over_a_restore(server, tmp_path, dart_test: str) -> None:  # noqa: F811
    from tests.test_cross_client_password_change import _phone

    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    cli._server_connect_flow(url, laptop, PASSWORD)
    bob, bob_vault = _logged_member(url, tmp_path, laptop, "bob", keep=True)
    bob_fingerprint = bob_vault.keypair.fingerprint
    bob_vault.lock()
    _logged_member(url, tmp_path, laptop, "carol")
    dave = _logged_member(url, tmp_path, laptop, "dave")
    second = _vault(tmp_path / "second", "admin")
    cli._server_connect_flow(url, second, PASSWORD)
    backup = copy.deepcopy(db._storage)
    # The laptop hands the role to Dave; the phone pulls it.
    hand_over_admin(laptop, _client(laptop, url), dave, lambda _fp: True)

    def restored_and_handed_to_bob():
        db._storage.clear()
        db._storage.update(copy.deepcopy(backup))
        desk = _client(second, url)
        desk.pull()
        hand_over_admin(second, desk, bob, lambda _fp: True)

    out = _phone(url, tmp_path, {
        "username": "carol", "password": PASSWORD, "bob": bob, "bob_fingerprint": bob_fingerprint,
        "author_fingerprint": laptop.keypair.fingerprint,
    }, {"pulled": restored_and_handed_to_bob}, dart_test)
    assert "All tests passed!" in out, out
    laptop.lock()
    second.lock()


def test_the_phone_names_the_way_out(server, tmp_path):  # noqa: F811
    _handed_away_over_a_restore(server, tmp_path, "test/r13_phone_fork_way_out_named_test.dart")


def test_the_phone_follows_once_its_user_gives_the_lost_records_up(server, tmp_path):  # noqa: F811
    _handed_away_over_a_restore(server, tmp_path, "test/r13_phone_follow_server_test.dart")
