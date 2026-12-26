"""Review 3 of lost grant D, N1 (D4 (1)): an admin hands the role over while
the team log names a folder the server lost with its database.

The laptop shared G after the backup; the whole database was restored and
another device changed the team first. The laptop makes the lost records again,
so the log names G, whose rows are gone, while the laptop's key store still
opens its key (D3). seal_handover_envelopes sealed that key to the new admin
with no row to put the envelope on: IntegrityError, on every try. The second
desktop, which never held the key, could hand over; with one desktop there was
no way out.
"""

from __future__ import annotations

import copy

from sezam import teamlog
from sezam.vault.team_migration import hand_over_admin
from tests import lost_grant as lg
from tests.test_integration_client_server import _client, server  # noqa: F401
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_grant_key import _another_device_was_first, _resync, _team, _whole_restore
from tests.test_r13_removal_unnamed import _nothing_waits, _secret


def test_the_role_goes_over_without_the_lost_folders_key(server, tmp_path, monkeypatch):  # noqa: F811
    run = _team(server, tmp_path, monkeypatch, "read")
    backup = copy.deepcopy(run.db._storage)
    lost = run.laptop.create_node("G")
    _sync(run.laptop, run.url)
    lg._give(run, "dave", lost, "read")
    _whole_restore(run, backup)
    _another_device_was_first(run)
    for vault in (run.laptop, run.short, *run.vaults.values()):
        _resync(run, vault)
    assert lg.settle(run) == []
    key = teamlog.current_key(_state(run.db), lost)
    run.laptop.dek_mgr.unlock_dek(key)
    assert run.laptop.db.fetchone("SELECT 1 FROM deks WHERE id = ?", (key,)) is None

    hand_over_admin(run.laptop, _client(run.laptop, run.url), run.ids["dave"], lambda _fp: True)

    assert lg.settle(run) == []
    dave = run.vaults["dave"]
    assert teamlog.is_admin(_state(run.db), run.ids["dave"])
    # He does an admin's work: Carol goes, and what he writes then reaches everybody the log
    # lets read F (the former admin is none of them until he shares it).
    lg.revocation.revoke_member(dave, _client(dave, run.url), run.ids["carol"])
    run.vaults.pop("carol")
    item = _secret(run, dave, "later")
    assert lg.settle(run) == []
    for vault in (dave, run.vaults["bob"], lg.fresh_device(run, "dave-new", "dave")):
        _sync(vault, run.url)
        assert vault.get_field_value(item, "password") == "later"
        assert vault.get_field_value(run.items["x"], "password") == "v1"
    _nothing_waits(run, run.laptop, run.short, dave)
