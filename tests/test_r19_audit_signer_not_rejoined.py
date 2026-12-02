"""R19 (manual stateful-deep 46855934415 on 7ec9040, SecondAdminMachine@48):
'W: sign in -> REJECT audit ... invalid audit signature'.

A second admin (m6) re-keyed a folder while it held the role (it revoked
m7) and handed the role back. The server then lost its database and A
reseeded it: the reseed sends back every audit record A holds, m6's re-key
among them, but the emptied server has no account for m6 until m6's own
'sezam server rejoin'. A's browser signed in before that: it found no keys
for the record's actor on the server and refused the whole pull. The phone
refused it the same way ('REJECT owner m6 - public keys unavailable').

e98b5a2 gave the desktop the keys the trusted team log names for a member
(_log_member_key_ring); the seed went green there only because m6 now
rejoins before the browser signs in. A member may come back late or never;
the browser and the phone take the signer's keys from the log they trust,
as the desktop does.
"""

import sys

import pytest

from sezam import teamlog
from sezam.vault.reseed import ReseedError, reseed_server
from tests import test_sync_state_machine as sm
from tests.test_sync_state_machine import SecondAdminMachine, _Scripted, loopback_server  # noqa: F401


def _reseeded_before_the_former_admin_rejoins(m) -> str:
    """m6 re-keys as admin and hands the role back; the server is lost and A
    reseeds it. Returns m6's id; the server has no account for it yet."""
    admin = m._second_admins()[0]
    target = next(u for u in m._active_members() if u not in m.admins)
    m.second_admin_revokes(_Scripted(admin=admin, member=target), None)
    assert any(line.endswith("-> re-keyed 1") for line in m.log), m._trace()
    m._pull("A")
    m.db = m.server.reset()
    m.server_known = {}
    m.backup = None
    result = reseed_server(m.devices["A"].vault, m.url, m._account_password())
    assert not result["conflicts"], result
    assert admin not in {u["id"] for u in m.db._storage["users"]}
    parse = m.devices["A"].client._parse_audit_payload
    assert any(o["object_type"] == "audit" and parse(o["id"], bytes(o["payload"]), o["version"])["actor_id"] == admin
               for o in m.db._storage["vault_objects"]), "the reseed sent no audit record of m6's re-key"
    return admin


def _finish_the_reseed(m) -> None:
    """The rest of the reseed as operator_loses_the_server_and_a_device_reseeds
    makes it, so teardown settles."""
    for other in sorted(set(m.devices) - {"A"}):
        m._full_resync(other)
    for user_id, member in sorted(m.members.items()):
        if member.vault is None:
            continue
        try:
            m._rejoin(user_id)
        except ReseedError:
            assert user_id in m.revoked
    assert teamlog.is_admin(teamlog.replay(m._server_log()), m.devices["A"].vault.db.get_meta("user_id"))


@pytest.mark.skipif(not sm.NODE, reason="the browser runs in node")
def test_browser_signs_in_on_a_reseeded_server_before_the_former_admin_rejoins(loopback_server, monkeypatch):  # noqa: F811
    monkeypatch.setattr(sys.modules[sm.__name__], "coverage_event", lambda _name: None)
    SecondAdminMachine.server = loopback_server
    m = SecondAdminMachine()
    try:
        _reseeded_before_the_former_admin_rejoins(m)
        m.open_web_tab()  # before: REJECT audit <m6's re-key> - invalid audit signature
        assert m.web_view["unlocked"]
        _finish_the_reseed(m)
    finally:
        m.teardown()


def test_phone_signs_in_on_a_reseeded_server_before_the_former_admin_rejoins(loopback_server, monkeypatch):  # noqa: F811
    sm._phone_or_skip()
    monkeypatch.setattr(sys.modules[sm.__name__], "coverage_event", lambda _name: None)
    monkeypatch.setattr(sys.modules[sm.__name__], "PHONE", True)
    SecondAdminMachine.server = loopback_server
    m = SecondAdminMachine()
    try:
        _reseeded_before_the_former_admin_rejoins(m)
        m.open_phone()  # before: REJECT owner <m6> - public keys unavailable
        assert m.phone_view["unlocked"] and m.phone_view["session"]
        _finish_the_reseed(m)
    finally:
        m.teardown()
