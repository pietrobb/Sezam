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
