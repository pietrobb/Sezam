"""Review c02cc47 R17-R9c W2, web: while the page refuses the team log, the
write gate (assertTeamLogAllowsWrite) threw the pull's refusal itself, which
lacked `teamLogRefused`. Every caller that sets a refused write aside reads
that flag (resealOwnWritesUnderSuccessors: `continue`, a member's or a team
write; reviveFoldersOfUnsentWork: the folder stays refused; Retry's
revocations: the rest goes on), so a team write the gate refused there threw
out of the whole pull instead, and the personal tree did not open (INV-7: a
refused log refuses the team, never the vault).
"""

from __future__ import annotations

from tests.test_review_web import _function, _run_source, pytestmark  # noqa: F401

ME = "01ME000000000000000000000A"


def _gate_refusals():
    state = {"userId": ME, "syncObjects": {}, "nodes": {}, "deks": {}, "teamLog": None}
    script = """(() => {
        const refusals = [
            teamLogMismatch('has another record at a seq this browser saw', 'differs'),
            teamLogMismatch('anchor held in this browser cannot be read', 'local_damaged'),
            teamLogUnreachable('The team log'),
        ];
        return refusals.map(refusal => {
            state.teamLogRefusal = refusal;
            try {
                assertTeamLogAllowsWrite({ id: 'E1', object_type: 'entry', parent_ref: 'TEAM', version: 2 });
                return 'allowed';
            } catch (err) {
                return { same: err === refusal, refused: err.teamLogRefused === true,
                         cause: err.teamLogCause ?? null };
            }
        });
    })()"""
    return _run_source(
        "\n".join(
            _function(name)
            for name in (
                "teamLogMismatch",
                "teamLogUnreachable",
                "assertTeamLogAllowsWrite",
                "webPersonalWrite",
                "payloadDekId",
            )
        ),
        script,
        state,
    )


OTHER = "01OTHER0000000000000000000"

# trashedNode opens a tombstone's sealed meta; here it answers what it opened.
TRASHED = """
function trashedNode(nodeId, objects) {
    const obj = objects?.[nodeId];
    if (!obj?.is_deleted) return null;
    return { id: nodeId, parent_ref: obj.parent_ref, dekId: obj.opened_dek, signer: obj.signer,
             personal: !!obj.personal_meta };
}
"""


def _tree_with_trash(deleted: dict):
    """R (a live personal root) and the tombstones `deleted`."""
    state = {
        "userId": ME,
        "nodes": {"R": {"parent_ref": None, "personal": True, "dekId": "KR"}},
        "syncObjects": {
            "R": {"id": "R", "object_type": "node", "signer": ME, "is_deleted": False},
            **{
                id_: {"id": id_, "object_type": "node", "is_deleted": True, **rec}
                for id_, rec in deleted.items()
            },
        },
    }
    script = """(() => {
        const tree = webPersonalTree(state.nodes, state.syncObjects);
        return { roots: tree.roots, tree: tree.tree,
                 underS: webInPersonalTree(state.nodes, state.syncObjects, 'S') };
    })()"""
    return _run_source(
        TRASHED + _function("webPersonalTree") + "\n" + _function("webInPersonalTree"),
        script,
        state,
    )


def test_a_folder_deleted_below_a_personal_root_stays_on_the_way_to_it():
    # The desktop's in_personal_tree walks deleted folders too: an item kept
    # (or restored) under S, while the log is refused, is a personal write.
    result = _tree_with_trash({"S": {"parent_ref": "R", "signer": ME, "opened_dek": "KR"}})
    assert result == {"roots": ["R"], "tree": ["R", "S"], "underS": True}


def test_a_deleted_folder_is_never_a_root_nor_anothers_own():
    result = _tree_with_trash({
        # a deleted top-level personal folder: the desktop takes live roots only
        "T": {"parent_ref": None, "signer": ME, "opened_dek": "KT", "personal_meta": True},
        # a tombstone another account signed below the root
        "S": {"parent_ref": "R", "signer": OTHER, "opened_dek": "KR"},
    })
    assert result == {"roots": ["R"], "tree": ["R"], "underS": False}


def test_a_team_write_the_refused_log_stops_is_a_refused_write():
    assert _gate_refusals() == [
        {"same": True, "refused": True, "cause": "differs"},
        {"same": True, "refused": True, "cause": "local_damaged"},
        {"same": True, "refused": True, "cause": "unreachable"},
    ]
