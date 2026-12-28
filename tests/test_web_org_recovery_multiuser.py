"""Lockout review #3 (web): a new password in an organization with several users.

The old code compared every DEK object the server returned (colleagues' too)
with the DEKs this browser holds, so recovery failed whenever anyone else had
a vault on the server. SPEC G4: an own one that does not open is named to the
server and stays as it is; it stops nothing.
"""

from __future__ import annotations

import json

from tests.test_review_web import _function, _run, pytestmark  # noqa: F401


def own_deks(records: str, opened: list[str]) -> dict:
    """``ownDeksUnder`` over ``records`` (js: id -> record), with a KEK that
    opens ``opened``: the ids it seals again, and those it names."""
    script = f"""(async () => {{
      state.syncObjects = {records};
      state.userId = 'ME';
      rewrappedDek = async (obj, version) => {json.dumps(opened)}.includes(obj.id) ? {{ id: obj.id, version }} : null;
      const {{ objects, unopened }} = await ownDeksUnder(new Uint8Array(32), sodium);
      return {{ sealed: objects.map(o => o.id), unopened, versions: objects.map(o => o.version) }};
    }})()"""
    out = _run(["syncObjectRecord", "ownDeksUnder"], script)
    assert set(out.pop("versions")) <= {2}
    return out


def _own(objects: list[dict], opened: list[str]) -> dict:
    return own_deks(json.dumps({obj["id"]: obj for obj in objects}), opened)


def _dek(dek_id: str, owner: str | None, deleted: int = 0) -> dict:
    obj = {"id": dek_id, "object_type": "dek", "is_deleted": deleted, "version": 1}
    if owner is not None:
        obj["owner_id"] = owner
    return obj


def test_colleagues_deks_do_not_block_recovery():
    objects = [_dek("MINE", "ME"), _dek("THEIRS", "OTHER"), _dek("GONE", "ME", 1)]
    assert _own(objects, ["MINE"]) == {"sealed": ["MINE"], "unopened": []}


def test_an_own_dek_the_old_kek_cannot_open_is_named_and_stops_nothing():
    objects = [_dek("MINE", "ME"), _dek("BROKEN", "ME")]
    assert _own(objects, ["MINE"]) == {"sealed": ["MINE"], "unopened": ["BROKEN"]}


def test_dek_without_owner_counts_as_own():
    assert _own([_dek("LEGACY", None)], []) == {"sealed": [], "unopened": ["LEGACY"]}
    assert _own([_dek("THEIRS", "OTHER")], []) == {"sealed": [], "unopened": []}


def test_recovery_rewraps_only_own_kek_deks():
    for source in ("handleOrgRecovery", "replaceWebPasswordLocked", "ownDeksUnder"):
        assert "Object.entries(state.deks)" not in _function(source)
    assert "await ownDeksUnder(kek, _sodium)" in _function("replaceWebPasswordLocked")
