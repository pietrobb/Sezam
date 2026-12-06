"""Review 12 of d70aba5 (core, low): a missing input read as "nothing against it".

The server's restored-keys refusal took a left-out ``account`` for "no such
account" and refused nothing; the personal tree's owner took a folder it was
not given, or a top-level owner nobody asked about, for "the admin's", so a
member's personal folder became the shared tree. A caller that forgets a
field (a refactor, a new client) must get an error, never a permission.
"""
import json
from pathlib import Path

import pytest

from sezam.vault import sync_core

VECTORS = json.loads((Path(__file__).parent / "vectors" / "server_rules.json").read_text(encoding="utf-8"))
M = "01JF00000000000000000000MM"


def _input(case: dict) -> dict:
    return {k: v for k, v in case.items() if k not in ("name", "expect")}


def _refused_restore() -> dict:
    return next(_input(c) for c in VECTORS["restored_keys"] if c["account"] is not None and c["expect"] == "keys")


def test_a_restore_without_the_account_is_no_answer():
    given = _refused_restore()
    assert sync_core.call("server_restored_keys_refusal", **given) == "keys"
    for left_out in ("account", "before"):
        partial = {k: v for k, v in given.items() if k != left_out}
        with pytest.raises(ValueError, match=f"missing field `{left_out}`"):
            sync_core.call("server_restored_keys_refusal", **partial)
    account = given["account"]
    for left_out in ("signing_pk", "encryption_pk"):
        with pytest.raises(ValueError, match=f"missing field `{left_out}`"):
            sync_core.call("server_restored_keys_refusal",
                           **{**given, "account": {k: v for k, v in account.items() if k != left_out}})


def test_a_personal_tree_is_not_the_admin_s_for_an_unasked_owner():
    nodes = {"n000": [M, "n001"], "n001": [M, None]}
    assert sync_core.call("server_tree_owner", node_id="n000", nodes=nodes, ever_admin={M: False}) == M
    with pytest.raises(ValueError, match="was not asked"):
        sync_core.call("server_tree_owner", node_id="n000", nodes=nodes, ever_admin={})
    with pytest.raises(ValueError, match="missing field `ever_admin`"):
        sync_core.call("server_tree_owner", node_id="n000", nodes=nodes)


def test_a_personal_tree_is_not_the_admin_s_for_an_unread_folder():
    with pytest.raises(ValueError, match="folder n001 not read"):
        sync_core.call("server_tree_owner", node_id="n000", nodes={"n000": [M, "n001"]}, ever_admin={M: False})
    with pytest.raises(ValueError, match="folder zz not read"):
        sync_core.call("server_tree_owner", node_id="zz", nodes={}, ever_admin={})
    with pytest.raises(ValueError, match="missing field `node_id`"):
        sync_core.call("server_tree_owner", nodes={}, ever_admin={})
    # What the server reads stays answered: a folder it found nothing for.
    assert sync_core.call("server_tree_owner", node_id="n000", nodes={"n000": [M, "n001"], "n001": None},
                          ever_admin={}) is None
    assert sync_core.call("server_tree_owner", node_id=None, nodes={}, ever_admin={}) is None
