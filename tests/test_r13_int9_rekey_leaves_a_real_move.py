"""R13 int9-fix review 2 (B1): the page's re-key writes back only a copy the
log refused for good.

Revision 1 (bfc33ec) wrote the copy it took back over any copy the log
refused, unless that copy was under another key of the same folder. A log
the honest server lost (or whose tail it held back) also refuses a member's
real write: Dave, an Ops writer by the log the server lost, moved Sub from F
into Ops and edited x; the phone put its shorter copy of the log back (Dave
only reads Ops there), so the pull refused his move. An old admin tab that
took Sub and x in F before revoked Carol, and wrote Sub and x back into F
holding 'v1', signed by the admin: Dave's move and edit were lost on every
device. web-p7 says so itself (restoreRefusedFoldersAbove: 'Not on its own:
a log the server held back can be what refused a member's real move'), as
the desktop's refused_for_good does.

Now a refused copy is written back only when its signer is the member being
removed or one the log holds as removed; any other is left alone, as before
web-p7 and as a new tab does (nothing is built on its stale base, so the
batch goes through).
"""

from __future__ import annotations

import pytest

from sezam import teamlog
from sezam.vault import revocation
from tests.test_integration_client_server import PASSWORD, _client, server  # noqa: F401  (fixture)
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_rotation_meets_a_key_the_log_lost import _join, _lose_the_log
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review_web import pytestmark  # noqa: F401  (node 24)
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.web_tab import WebTab


@pytest.mark.parametrize("reload", [False, True], ids=["old tab", "old tab reloaded"])
def test_an_old_tab_revoking_leaves_a_members_real_move_the_lost_log_refuses(
        server, tmp_path, monkeypatch, reload):  # noqa: F811
    """Red on bfc33ec: Sub v3 back in F and x v4 holding 'v1', both signed by
    the admin; Dave reads 'v1' on every device."""
    url, db = server
    laptop, phone = _two_devices(url, tmp_path)
    laptop_client = _client(laptop, url)
    folder = _folder(laptop)
    ops = laptop.create_node("Ops")
    laptop_client.push()
    dave_id, dave = _join(url, laptop_client, tmp_path, monkeypatch, "dave")
    carol_id, _carol = _join(url, laptop_client, tmp_path, monkeypatch, "carol")
    ok = lambda _fp: True  # noqa: E731
    revocation.grant_member(laptop, laptop_client, dave_id, folder, "write", confirm_fingerprint=ok)
    revocation.grant_member(laptop, laptop_client, carol_id, folder, "write", confirm_fingerprint=ok)
    revocation.grant_member(laptop, laptop_client, dave_id, ops, "read", confirm_fingerprint=ok)
    _sync(dave, url)
    sub = dave.create_node("Sub", parent_id=folder)
    x = dave.create_entry(sub, "x", [{"key": "password", "value": "v1", "sensitive": True}])
    _sync(dave, url)
    _client(phone, url).pull()  # the phone's copy of the log: Dave reads Ops
    tabs = [WebTab(url, tmp_path / "old.log")]  # takes Sub and x in F
    try:
        assert tabs[-1].do("login", username="admin", password=PASSWORD)["error"] is None
        revocation.grant_member(laptop, laptop_client, dave_id, ops, "write", confirm_fingerprint=ok)
        _sync(dave, url)
        dave.move_node(sub, ops)
        dave.update_entry(x, fields=[{"key": "password", "value": "dave-edit", "sensitive": True}])
        _sync(dave, url)
        moved_sub, edited_x = dict(_server_object(db, sub)), dict(_server_object(db, x))
        assert moved_sub["parent_ref"] == ops and edited_x["signature_user_id"] == dave_id
        _lose_the_log(db)
        phone_client = _client(phone, url)
        phone_client.push()  # its shorter copy goes back: Dave only reads Ops
        phone_client.pull()
        assert not teamlog.may_write(_state(db), ops, dave_id)
        assert tabs[-1].do("refresh")["error"] is None  # Dave's move is refused, kept apart
        if reload:
            idb = tabs[-1].close()
            tabs.append(WebTab(url, tmp_path / "reload.log", idb=idb))
            assert tabs[-1].do("login", username="admin", password=PASSWORD)["error"] is None
        revoked = tabs[-1].do("revoke", user_id=carol_id)
        assert revoked["error"] is None, revoked  # no lockout: nothing built on the stale base
    finally:
        for tab in tabs:
            tab.kill()
    assert not _state(db).members[carol_id].active
    # Dave's copies are left as they are: his move, his edit, his signature.
    for obj_id, before in ((sub, moved_sub), (x, edited_x)):
        after = _server_object(db, obj_id)
        assert {k: after[k] for k in ("version", "payload_hash", "parent_ref", "signature_user_id")} == \
            {k: before[k] for k in ("version", "payload_hash", "parent_ref", "signature_user_id")}
    # The laptop, which holds the log the server lost, makes its grant again
    # (Dave's device follows no fork without it); then Dave syncs, and his
    # edit stands ('v1' on bfc33ec, the admin's write-back). What the laptop
    # itself does with Dave's refused copies is the desktop's path
    # (review 2 R3, routed with R1): it seals the Sub it took over his move.
    _sync(laptop, url)
    _sync(dave, url)
    assert dave.get_field_value(x, "password") == "dave-edit"
