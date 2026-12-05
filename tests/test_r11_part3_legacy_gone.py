"""R11 part 3 (review 11 of de4a8891): code that existed only for older
versions is gone. Nobody runs those versions; each path below was surface.

Key vouchers: an identity rotation carries the lists of everything the old
key signed (the server refuses one that leaves something out), so the list a
device posted of the versions it held, for rotations from before #443, has
nothing left to cover. The server takes no such list.
"""

from __future__ import annotations

import pytest

from sezam import key_vouchers as kv
from tests.test_key_vouchers_server import _entry
from tests.test_review2_rotation_server import USER_ID, _auth, _seeded
from tests.test_server_spec import app_client, mock_db  # noqa: F401  (fixtures)


@pytest.mark.asyncio
async def test_the_server_takes_no_list_outside_a_rotation(app_client, mock_db):  # noqa: F811
    sk, token = await _seeded(app_client, mock_db)

    resp = await app_client.post(
        "/api/users/me/key-vouchers", json=kv.sign_vouchers(USER_ID, sk, [_entry(mock_db)]), headers=_auth(token)
    )

    assert resp.status_code in (404, 405), resp.text
    assert mock_db._storage["key_vouchers"] == []


OWN = "01JOWN00000000000000000001"
OTHER = "01JOTHER000000000000000001"


def _folder(signer: str, **extra) -> dict:
    return {"id": "01JNODE0000000000000000001", "object_type": "node", "parent_ref": None,
            "is_deleted": False, "signer": signer, "head": "", **extra}


@pytest.mark.parametrize("field", [{"access_level": "write"}, {"target_user_id": OWN}])
def test_the_core_takes_no_unsigned_grant(field):
    """An envelope's access_level and target were the write grant of a vault
    without a log (ROOT_CAUSE_PLAN S6); the core reads neither and refuses them."""
    from sezam.vault import sync_core

    with pytest.raises(ValueError):
        sync_core.call("authority_unauthorized_writes", objects=[_folder(OWN, **field)], own_user_id=OWN)


def test_without_a_log_another_accounts_write_is_refused_not_kept_for_later():
    """Without a log the organisation is one account: another account's write
    is a server lie. The desktop kept it (NO_LOG_WRITES_META) to judge again
    once a log came; web and phone did not. Now it is a refusal like any other."""
    from sezam.vault import sync_core, sync_writers

    verdict = sync_core.call("authority_unauthorized_writes", objects=[_folder(OTHER)], own_user_id=OWN)

    assert verdict["blocked"] == [_folder(OTHER)["id"]]
    assert "no_log" not in verdict
    assert "team log" in verdict["refusals"][_folder(OTHER)["id"]]
    assert not hasattr(sync_writers, "NO_LOG_WRITES_META")


def test_the_web_pull_reseals_nothing_an_older_web_build_made():
    """Older web builds sealed what was below a personal folder with the
    account root key; every web pull re-sealed such objects under the
    personal key (migrateLegacyPersonalDescendants). Today's web seals a
    personal branch with its personal key when it makes it
    (test_web_personal_branch), so the repair only re-wrote objects on a
    server's word about their keys."""
    from tests.test_review_web import APP
    from server.app.unsigned_fields import CLIENT_FIELDS

    assert "migrateLegacyPersonalDescendants" not in APP
    assert not any("migrateLegacyPersonalDescendants" in field.why + "".join(field.checks)
                   for field in CLIENT_FIELDS["web"].values())
