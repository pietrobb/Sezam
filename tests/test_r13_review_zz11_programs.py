"""Review 13 (06c2adf) replays zz11-0 and zz11-1: what the narrowed oracle relies on.

zz11-0 (SecondAdminMachine): C, connected before A changed the password,
cannot open the folder keys A wrapped again under the new KEK. The decryption
check leaves C out while the server holds a later key epoch of its account;
this test checks that C's sync refuses then (KeyEpochStale) and that, once C
takes the change over, it reads every item. Since the key store (R1) such a
device still reads with the keys it opened before the change, so the test
finds the devices behind it itself, not only through the decryption check.

zz11-1 (TeamLogMachine): the withheld-archive check compares live folders
only; this test checks the program deletes a folder on the server (its
tombstone, or the copy GC collected) and that the run passes the check.
"""

from __future__ import annotations

import pytest
from hypothesis import HealthCheck, Phase, given, settings, strategies as st

from sezam.vault.sync_client import KeyEpochStale
from tests import property_seeds
from tests.test_sync_state_machine import (  # noqa: F401  (fixture)
    SecondAdminMachine,
    TeamLogMachine,
    loopback_server,
    snapshot,
)


def _program(name: str) -> dict:
    return next(p for p in property_seeds.load_programs("test_sync_state_machine.py") if p["name"] == name)


def _run(machine_class, program: dict, check) -> None:
    seen = {}

    class Run(machine_class):
        def teardown(self):
            try:
                check(self)
                seen["done"] = True
            finally:
                super().teardown()

    @settings(max_examples=1, database=None, deadline=None, phases=[Phase.generate],
              suppress_health_check=list(HealthCheck))
    @given(st.none())
    def once(_):
        property_seeds._run_program(Run, program)

    once()
    assert seen.get("done")


def test_a_device_behind_the_password_change_refuses_to_sync_and_reads_after_taking_it_over(loopback_server):  # noqa: F811
    SecondAdminMachine.server = loopback_server
    left_out: set[str] = set()

    class Recording(SecondAdminMachine):
        def _behind_a_key_change(self, dev) -> bool:
            behind = super()._behind_a_key_change(dev)
            if behind:
                left_out.update(name for name, d in self.devices.items() if d is dev)
            return behind

    def check(machine):
        # R1 (5f0e667): a device behind the change keeps the folder keys it
        # opened before it (key_store, D3), so it reads and the decryption
        # check may never ask; record the devices behind it directly too.
        left_out.update(name for name, dev in machine.devices.items() if machine._behind_a_key_change(dev))
        assert left_out, "the program no longer leaves a device behind a key change"
        for name in sorted(left_out):
            dev = machine.devices[name]
            if machine._behind_a_key_change(dev):
                with pytest.raises(KeyEpochStale):
                    dev.client.pull()
                machine._take_over_account_keys(name, abandon=False)
            assert not machine._behind_a_key_change(dev)
            unreadable = {obj: state for obj, state in snapshot(dev.vault).items()
                          if str(state[1]).startswith("<unreadable")}
            assert not unreadable, f"{name} still cannot read {unreadable}"

    _run(Recording, _program("SecondAdminMachine-r13-review-zz11-0"), check)


def test_a_folder_deleted_on_the_server_is_left_out_of_the_withheld_archive_check(loopback_server):  # noqa: F811
    TeamLogMachine.server = loopback_server

    def check(machine):
        deleted = {line.rsplit(" ", 1)[1] for line in machine.log if ": delete folder " in line}
        storage = machine.db._storage
        on_server = {o["id"] for o in storage["vault_objects"] if o.get("is_deleted")}
        on_server |= {str(o.get("object_id") or o.get("id")) for o in storage["collected_objects"]}
        assert deleted & on_server, "the program no longer deletes a folder on the server"

    _run(TeamLogMachine, _program("TeamLogMachine-r13-review-zz11-1"), check)
