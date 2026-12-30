"""The test hook behind no_device_loses_key_material (R1, review 1 of WP2, B1).

The invariant counts a key unlock_dek returned outside a transaction, or
inside one that committed; only a key opened inside a transaction that rolled
back (a pull refused as a rollback undoes the rows that opened it) is left
out. A key the log refuses for a while is refused, not lost, and is checked
again afterwards. Each case opens a key no key_store row holds, then removes
its only mirror row.
"""

from __future__ import annotations

import os

import pytest

import tests.test_sync_state_machine as sm
from sezam.crypto.aead import encrypt_dek_wrap
from sezam.models import new_ulid, ulid_to_bytes
from sezam.vault.crud import Vault
from tests.test_integration_client_server import PARAMS, PASSWORD


class _Device:
    def __init__(self, vault):
        self.vault = vault


class _Machine:
    def __init__(self, vault):
        self.devices = {"A": _Device(vault)}
        self.members = {}
        self.phone = None

    def _trace(self):
        return "<trace>"


def _unkept_key(vault) -> str:
    key = new_ulid()
    wrapped = encrypt_dek_wrap(os.urandom(32), vault.dek_mgr._kek,
                               ulid_to_bytes(vault.dek_mgr.kek_dek_id), ulid_to_bytes(key))
    with vault.db.transaction():
        vault.db.execute("INSERT INTO deks (id, node_id, scope, encrypted_dek, version) VALUES (?, NULL, 'folder', ?, 1)",
                         (key, wrapped))
    return key


def _lose(vault, key):
    vault.dek_mgr._forget_cached(key)
    with vault.db.transaction():
        vault.db.execute("DELETE FROM deks WHERE id = ?", (key,))


class _Undone(Exception):
    pass


def _open(vault, key, where):
    db, mgr = vault.db, vault.dek_mgr
    if where == "outside":
        mgr.unlock_dek(key)
    elif where == "committed transaction":
        with db.transaction():
            mgr.unlock_dek(key)
    elif where == "committed begin":
        db.begin()
        mgr.unlock_dek(key)
        db.commit()
    elif where == "savepoint in a committed transaction":
        db.begin()
        with db.transaction():
            mgr.unlock_dek(key)
        db.commit()
    elif where == "rolled back":
        db.begin()
        mgr.unlock_dek(key)
        db.rollback()
    elif where == "rolled back savepoint":
        with pytest.raises(_Undone), db.transaction():
            mgr.unlock_dek(key)
            raise _Undone
    elif where == "savepoint rolled back in a committed transaction":
        db.begin()
        with pytest.raises(_Undone), db.transaction():
            mgr.unlock_dek(key)
            raise _Undone
        db.commit()
    elif where == "committed savepoint in a rolled back transaction":
        db.begin()
        with db.transaction():
            mgr.unlock_dek(key)
        db.rollback()
    else:
        raise AssertionError(where)


@pytest.fixture
def machine(tmp_path):
    vault = Vault.create(tmp_path / "v", PASSWORD, PARAMS)
    sm._record_opened_keys(True)
    try:
        yield _Machine(vault)
    finally:
        sm._record_opened_keys(False)
        vault.lock()


@pytest.mark.parametrize("where", [
    "outside", "committed transaction", "committed begin", "savepoint in a committed transaction",
])
def test_a_key_opened_and_lost_is_reported(machine, where):
    vault, check = machine.devices["A"].vault, sm.SyncMachine.no_device_loses_key_material
    check(machine)
    key = _unkept_key(vault)
    _open(vault, key, where)
    check(machine)  # it still opens: nothing to report
    _lose(vault, key)
    with pytest.raises(AssertionError, match="kept it nowhere"):
        check(machine)


@pytest.mark.parametrize("where", [
    "rolled back", "rolled back savepoint", "savepoint rolled back in a committed transaction",
    "committed savepoint in a rolled back transaction",
])
def test_a_key_opened_only_in_what_rolled_back_is_not_counted(machine, where):
    vault, check = machine.devices["A"].vault, sm.SyncMachine.no_device_loses_key_material
    check(machine)
    key = _unkept_key(vault)
    _open(vault, key, where)
    _lose(vault, key)
    check(machine)


def test_a_key_refused_for_a_while_is_checked_again(machine, monkeypatch):
    from sezam.vault.dek import DEKManager, TeamKeyRefused

    vault, check = machine.devices["A"].vault, sm.SyncMachine.no_device_loses_key_material
    check(machine)
    key = _unkept_key(vault)
    vault.dek_mgr.unlock_dek(key)
    real = DEKManager._team_key_state

    def refuse(self, dek_id):
        if dek_id == key:
            raise TeamKeyRefused("the log is being followed")
        return real(self, dek_id)

    monkeypatch.setattr(DEKManager, "_team_key_state", refuse)
    check(machine)  # refused now, not lost
    monkeypatch.setattr(DEKManager, "_team_key_state", real)
    _lose(vault, key)
    with pytest.raises(AssertionError, match="kept it nowhere"):
        check(machine)
