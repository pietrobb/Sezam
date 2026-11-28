"""Review 9 E3 (desktop): state another process reads and rewrites, written
without the sync lock or as a stale read-modify-write.

- ``forget_team_log_pin`` checked for unsent team changes and asked the server
  outside the sync lock, then deleted the log: a push or pull of another
  process in between queued or pinned what the forget then dropped.
- ``confirmed_member_keys`` was read, the user asked and the server called,
  then the whole dict written back: a confirmation another process made in
  between was lost.
- The unlock pinned the account anchor and folded personal folder keys with
  only the write lock: a sync of another process waiting for the server (its
  write lock given up) saw the pins and keys change under it.
"""

from __future__ import annotations

import pytest

from sezam.vault import oplock, personal_root, team_log_forget
from sezam.vault import crud as crud_module
from sezam.vault.sync_common import CONFIRMED_MEMBER_KEYS_META
from sezam.vault.team_log_local import CONFIRMED_GENESIS_META
from sezam.vault.team_migration import found_team_log
from sezam.vault.db import VaultDB
from tests.test_integration_client_server import PASSWORD, server  # noqa: F401
from tests.test_review13_forget_pin import _reseed_server
from tests.test_team_log_desktop import _confirm_founder, _found_with_bob, team  # noqa: F401
from tests.legacy_org import before_s6  # noqa: F401
from tests.test_team_log_migration import org  # noqa: F401


def test_forget_pin_checks_and_drops_under_the_sync_lock(team, monkeypatch):  # noqa: F811
    db, admin, client, bob, bob_client = team
    _found_with_bob(client, bob)
    _confirm_founder(admin, bob)
    bob_client.pull()
    old = bob_client.team_state().genesis_hash
    bob.db.set_meta(CONFIRMED_GENESIS_META, old)
    _reseed_server(db, client)

    held = {}
    real_queued, real_refusal = team_log_forget.queued_changes, bob_client.team_log_refusal

    def queued(vault_db):
        held["checked"] = oplock.holds_sync(vault_db.path)
        return real_queued(vault_db)

    def refusal():
        held["asked"] = oplock.holds_sync(bob.db.path)
        return real_refusal()

    monkeypatch.setattr(team_log_forget, "queued_changes", queued)
    monkeypatch.setattr(bob_client, "team_log_refusal", refusal)
    assert team_log_forget.forget_team_log_pin(bob, old[:16], bob_client) == {old}
    assert held == {"checked": True, "asked": True}


@pytest.mark.usefixtures("before_s6")  # the org fixture is a pre-S6 organisation
def test_a_member_confirmed_meanwhile_elsewhere_is_kept(org):  # noqa: F811
    """sync_common.confirm_member_keys reads and writes the list in one transaction."""
    _db, admin, admin_client, _bob, _bob_client, _carol, _ids, _ops, _dan = org
    other = VaultDB(admin.db.path)
    other.open()

    def meanwhile(_uid, _fp):
        # Another Sezam program of this account confirms someone else's key.
        confirmed = dict(other.get_meta_json(CONFIRMED_MEMBER_KEYS_META) or {})
        confirmed["01ELSEWHERECONFIRMED00000A"] = "fp-elsewhere"
        other.set_meta_json(CONFIRMED_MEMBER_KEYS_META, confirmed)
        return False

    try:
        found_team_log(admin, admin_client, meanwhile)
    finally:
        other.close()
    confirmed = admin.db.get_meta_json(CONFIRMED_MEMBER_KEYS_META)
    assert confirmed.get("01ELSEWHERECONFIRMED00000A") == "fp-elsewhere", confirmed


def test_the_unlock_pins_and_folds_under_the_sync_lock(team, monkeypatch):  # noqa: F811
    _db, admin, _client, _bob, _bob_client = team
    held = {}
    real_record, real_fold = crud_module.record_account_anchor, crud_module.fold_personal_tree_keys

    def record(db, keypair):
        held["pin"] = oplock.holds_sync(db.path)
        return real_record(db, keypair)

    def fold(db, dek_mgr):
        held["fold"] = oplock.holds_sync(db.path)
        return real_fold(db, dek_mgr)

    monkeypatch.setattr(crud_module, "record_account_anchor", record)
    monkeypatch.setattr(crud_module, "fold_personal_tree_keys", fold)
    admin.lock()
    admin.unlock(PASSWORD)
    assert held == {"pin": True, "fold": True}
    assert personal_root.fold_personal_tree_keys is real_fold  # only crud's name was replaced


def test_an_unlock_while_another_program_syncs_still_opens(team, monkeypatch):  # noqa: F811
    """INV-7: the unlock is never refused; what needs the lock waits."""
    _db, admin, _client, _bob, _bob_client = team
    monkeypatch.setattr(crud_module, "UNLOCK_SYNC_WAIT", 0.0, raising=False)
    path = admin.db.path
    admin.lock()
    import threading

    taken, release = threading.Event(), threading.Event()

    def other_program():
        other = VaultDB(path)
        other.open()
        try:
            # A sync waiting for the server: the sync lock held, the write lock given up.
            with oplock.exclusive(path), oplock.network(other):
                taken.set()
                release.wait(30)
        finally:
            other.close()

    thread = threading.Thread(target=other_program)
    thread.start()
    try:
        assert taken.wait(30)
        admin.unlock(PASSWORD)
        assert admin.is_unlocked
    finally:
        release.set()
        thread.join(30)
