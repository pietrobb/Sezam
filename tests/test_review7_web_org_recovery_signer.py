"""Review 7c10379 (web, medium): org recovery decided by the unsigned owner_id.

owner_id is the server's ACL metadata. A server naming a colleague the owner
of one of our DEKs had the recovery leave it out of the rewrap, so it stayed
under the KEK the recovery replaced and nothing opened it again; naming us the
owner of a colleague's DEK stopped the recovery. Ours is now what our KEK
opened or what we signed (the verified signature_user_id).
"""

from __future__ import annotations

import json

from tests.test_review_web import pytestmark  # noqa: F401
from tests.test_web_org_recovery_multiuser import own_deks


def _own(pulled: list[dict], opened: list[str]) -> dict:
    return own_deks(f"Object.fromEntries({json.dumps(pulled)}.map(o => [o.id, syncObjectRecord(o)]))", opened)


def _dek(dek_id: str, signer: str, owner: str) -> dict:
    return {"id": dek_id, "object_type": "dek", "signature_user_id": signer, "owner_id": owner,
            "version": 1, "is_deleted": 0, "payload": ""}


def test_our_dek_the_server_says_is_a_colleagues_is_still_rewrapped():
    pulled = [_dek("MINE", "ME", "ME"), _dek("ALSO_MINE", "ME", "BOB"), _dek("THEIRS", "BOB", "BOB")]
    assert _own(pulled, ["MINE", "ALSO_MINE"]) == {"sealed": ["MINE", "ALSO_MINE"], "unopened": []}


def test_our_signed_dek_the_server_hides_as_a_colleagues_is_named_if_unopened():
    """Signed by us but not opened: the person is told of it (SPEC G4)."""
    pulled = [_dek("MINE", "ME", "ME"), _dek("BROKEN", "ME", "BOB")]
    assert _own(pulled, ["MINE"]) == {"sealed": ["MINE"], "unopened": ["BROKEN"]}


def test_a_colleagues_dek_the_server_says_is_ours_does_not_stop_recovery():
    pulled = [_dek("MINE", "ME", "ME"), _dek("THEIRS", "BOB", "ME")]
    assert _own(pulled, ["MINE"]) == {"sealed": ["MINE"], "unopened": []}
