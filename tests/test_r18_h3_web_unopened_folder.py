"""Review f474fc4 R18-H3 (goal #514), web: an item queued below a folder
another device deleted, whose key this browser cannot open, stayed queued for
good: reviveFoldersOfUnsentWork refused the folder, the server refuses the
item, and nothing named it or dropped it. The desktop has 'sezam
discard-unopened' (20e0024). The bar now names the queued work in such a
folder (also in queued folders below it) and its button drops exactly that.
"""

from __future__ import annotations

from tests.test_review_web import _function, _run_source, pytestmark  # noqa: F401

STUBS = """
var BLOB_KIND = { NODE_META: 'node_meta' };
var dropped = null;
var shown = 0;
function decryptEnvelope() { throw new Error('no key for this folder'); }
async function saveWebDirtyState() {}
function oversizedQueuedObjects() { return []; }
function t(key, params) { return key + (params ? JSON.stringify(params) : ''); }
async function discardWebConflictedChanges(ids) { dropped = ids; }
function fakeElement(tag) {
    return { tag, children: [], listeners: {}, textContent: '',
             append(...nodes) { this.children.push(...nodes); },
             replaceChildren() { this.children = []; },
             addEventListener(name, fn) { this.listeners[name] = fn; },
             remove() { document.banner = null; } };
}
document.banner = null;
document.getElementById = () => document.banner;
document.createElement = fakeElement;
document.body = { appendChild(node) { document.banner = node; shown += 1; } };
window.confirm = () => true;
"""

SCRIPT = """(async () => {
    const revived = await reviveFoldersOfUnsentWork(null);
    const banner = document.banner;
    const button = banner && banner.children.find(c => c.id === 'sync-discard-unopened');
    if (button) button.listeners.click();
    await Promise.resolve();
    return {
        revived,
        unopened: [...state.unopenedDeletedFolders],
        queued: queuedInUnopenedFolders().map(q => q.id).sort(),
        message: banner ? banner.children[0].textContent : null,
        dropped: dropped && [...dropped].sort(),
    };
})()"""

FOLDER = "01FOLDERDELETEDELSEWHERE00"


def test_work_below_a_folder_the_page_cannot_open_is_named_and_dropped():
    state = {
        "outboxSent": {},
        "syncConflicts": {},
        "syncObjects": {
            FOLDER: {"id": FOLDER, "object_type": "node", "is_deleted": True, "version": 3,
                     "parent_ref": None, "payload": "AAAA"},
        },
        "outbox": {
            "E1": {"id": "E1", "object_type": "entry", "parent_ref": FOLDER, "version": 2},
            "S": {"id": "S", "object_type": "node", "parent_ref": FOLDER, "version": 1},
            "E2": {"id": "E2", "object_type": "entry", "parent_ref": "S", "version": 1},
            "OK": {"id": "OK", "object_type": "entry", "parent_ref": "LIVE", "version": 4},
        },
    }
    helpers = STUBS + "\n".join(_function(name) for name in (
        "reviveFoldersOfUnsentWork", "queuedInUnopenedFolders", "renderWebSyncConflicts",
    ))
    result = _run_source(helpers, SCRIPT, state)
    assert result["revived"] == 0
    assert result["unopened"] == [FOLDER]
    assert result["queued"] == ["E1", "E2", "S"]
    assert result["message"] and "sync.unopened_deleted_folder" in result["message"], result
    assert result["dropped"] == ["E1", "E2", "S"], result
