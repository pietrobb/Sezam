"""Who founded a team is not its admin for ever.

Anna gives the role to Boris. Ops gets a new key from him, he shares it with
her, makes a folder and shares it with Cyril, and gives the role back one day.
All that time she reads what she may on every program, also on one she signs
in to on the last day. His private things stay his.
"""

from __future__ import annotations

from contextlib import closing

import pytest

from sezam.vault.team_migration import hand_over_admin
from tests.test_integration_client_server import _client, _logged_member, _share_with_logged_member, server  # noqa: F401
from tests.three_programs import PROGRAMS, Desktop, program


def _found_from_the_top(kind, device, folder) -> bool:
    """Whether she finds the folder where she looks for one. The page shows it
    in the folder it lies in, which is Boris's own and has no name for her."""
    if kind == "desktop":
        return folder in {node["id"] for node in device.vault.list_nodes()}
    view = device.last["view"]
    return folder in (view["top"] if kind == "phone" else {node["id"] for node in view["nodes"]})


@pytest.mark.parametrize("kind", PROGRAMS)
def test_a_founder_reads_what_the_next_admin_seals_for_her(server, tmp_path, kind):  # noqa: F811
    url, _db = server
    with closing(Desktop(url, tmp_path / "anna", "anna")) as anna:
        ops = anna.vault.create_node("Ops")
        anna.write("vpn", "v1", ops)
        anna.sign_in()
        me = anna.vault.db.get_meta("user_id")
        boris_id, vault = _logged_member(url, tmp_path, anna.vault, "boris", keep=True)
        cyril_id = _logged_member(url, tmp_path, anna.vault, "cyril")
        _share_with_logged_member(url, anna.vault, boris_id, ops, "write")
        with closing(Desktop(url, tmp_path / "boris", "boris", vault)) as boris:
            with closing(program(kind, url, tmp_path / "hers", "anna")) as hers:
                hers.sign_in()
                assert hers.sync() is None and hers.shown() == {("vpn", "v1")}

                hand_over_admin(anna.vault, _client(anna.vault, url), boris_id, lambda _fingerprint: True)
                assert boris.sync() is None  # Ops gets a new key
                _share_with_logged_member(url, boris.vault, me, ops, "write")
                assert hers.sync() is None and hers.shown() == {("vpn", "v1")}
                hers.edit("vpn", "v2")
                assert hers.sync() is None and boris.sync() is None and boris.shown() == {("vpn", "v2")}

                projects = boris.vault.create_node("Projects")
                boris.write("plan", "p1", projects)
                boris.write("deep", "p2", boris.vault.create_node("Below", parent_id=projects))
                boris.write("bank", "his alone", boris.vault.create_node("Mine"))
                assert boris.sync() is None
                _share_with_logged_member(url, boris.vault, cyril_id, projects, "read")
                assert hers.sync() is None and hers.shown() == {("vpn", "v2")}

                hand_over_admin(boris.vault, _client(boris.vault, url), me, lambda _fingerprint: True)
                everything = {("vpn", "v2"), ("plan", "p1"), ("deep", "p2")}
                assert hers.sync() is None and hers.shown() == everything
                assert _found_from_the_top(kind, hers, projects)
            # One phone after the other: two at once in one test are too much for the test phone.
            with closing(program(kind, url, tmp_path / "new", "anna")) as new:
                new.sign_in()
                assert new.sync() is None and new.shown() == everything
                assert _found_from_the_top(kind, new, projects)
                new.edit("vpn", "v3")
                assert new.sync() is None and boris.sync() is None and ("vpn", "v3") in boris.shown()
