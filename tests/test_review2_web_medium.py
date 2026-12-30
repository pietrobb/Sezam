"""Review 2052248 R-H (web medium findings), run in node."""

from __future__ import annotations

import json

from tests.test_review2_web_crit import _class, _run
from tests.test_review_web import _function, pytestmark  # noqa: F401

ME = "01ME000000000000000000000A"
ADMIN = "01AD000000000000000000000A"
FOLDER = "01F0000000000000000000000A"
FOLDER_DEK = "01D0000000000000000000000A"
TIER2_DEK = "01Z0000000000000000000000A"  # newer ULID than FOLDER_DEK
KEY_HELPERS = _function("webKeyAuthors") + _function("webFolderTree")


# ── a tier-2 entry's DEK never becomes the folder DEK ──

def _folder_state(tier2_scope):
    return {
        "userId": ADMIN,
        "deks": {FOLDER_DEK: "x", TIER2_DEK: "y"},
        "nodes": {FOLDER: {"id": FOLDER, "parent_ref": None}},
        "entries": {"E": {"id": "E", "tier": 2, "dekId": TIER2_DEK, "parent_ref": FOLDER}},
        "syncObjects": {
            FOLDER_DEK: {"id": FOLDER_DEK, "object_type": "dek", "parent_ref": FOLDER, "scope": "folder",
                         "signer": ADMIN},
            # The desktop binds a tier-2 DEK to the entry's folder as well.
            TIER2_DEK: {"id": TIER2_DEK, "object_type": "dek", "parent_ref": FOLDER, "scope": tier2_scope,
                        "signer": ADMIN},
            "E": {"id": "E", "object_type": "entry", "parent_ref": FOLDER, "signer": ADMIN},
        },
    }


def test_tier2_dek_labelled_by_the_server_is_not_a_folder_dek():
    assert _run(_function("nearestFolderDekId") + _function("provenDekSuccessors") + KEY_HELPERS, f"nearestFolderDekId('{FOLDER}')",
                _folder_state("tier2")) == FOLDER_DEK


def test_tier2_dek_without_label_is_recognised_by_its_entry():
    assert _run(_function("nearestFolderDekId") + _function("provenDekSuccessors") + KEY_HELPERS, f"nearestFolderDekId('{FOLDER}')",
                _folder_state(None)) == FOLDER_DEK


# ── the root DEK cannot be redirected to someone else's DEK ──

def _select(nodes, sync_objects, kek, held):
    args = ", ".join(json.dumps(v) for v in (nodes, sync_objects))
    script = f"selectRootDekId({args}, new Set({json.dumps(kek)}), {json.dumps(held)}, '{ME}')"
    return _run(_function("selectRootDekId"), script)


def test_root_is_the_own_dek_heading_a_top_level_folder():
    nodes = [
        {"id": "N1", "parent_ref": None, "dekId": "OWNROOT", "owner_id": ME},
        {"id": "N0", "parent_ref": None, "personal": True, "dekId": "PERSONAL", "owner_id": ME},
    ]
    # A member's DEK labelled 'root' (or a legacy plaintext one) is not ours.
    sync = {"EVIL": {"id": "EVIL", "object_type": "dek", "scope": "root"}}
    assert _select(nodes, sync, ["OWNROOT", "PERSONAL"], {"OWNROOT": 1, "PERSONAL": 1, "EVIL": 1}) == "OWNROOT"


def test_root_label_counts_only_for_a_dek_our_kek_opens():
    sync = {
        "EVIL": {"id": "EVIL", "object_type": "dek", "scope": "root"},
        "AUDIT": {"id": "AUDIT", "object_type": "dek", "scope": "audit"},
    }
    # Old code: the first DEK found (here the audit DEK) became the root.
    assert _select([], sync, ["AUDIT"], {"AUDIT": 1}) is None
    sync["MINE"] = {"id": "MINE", "object_type": "dek", "scope": "root"}
    assert _select([], sync, ["AUDIT", "MINE"], {"AUDIT": 1, "MINE": 1}) == "MINE"


def test_second_admin_uses_the_shared_root_of_the_top_level_folder():
    nodes = [{"id": "N1", "parent_ref": None, "dekId": "ADMINROOT", "owner_id": ADMIN}]
    assert _select(nodes, {}, ["MYPERSONAL"], {"ADMINROOT": 1, "MYPERSONAL": 1}) == "ADMINROOT"


def test_pull_no_longer_trusts_legacy_plaintext_dek_objects():
    pull = _function("pullAndBuildTreeLocked")
    assert "meta.scope === 'root'" not in pull
    assert "selectRootDekId(" in pull


# ── a conflict can be resolved by taking the server version ──

def test_discarding_conflicted_changes_drops_them_and_pulls_the_full_snapshot():
    script = """(async () => {
      const calls = [];
      ensureSodium = async () => ({});
      saveWebDirtyState = async (objects, conflicts) => calls.push(['save', Object.keys(objects), Object.keys(conflicts)]);
      showWebServerCopy = async row => calls.push(['show', row.id]);
      pullAndBuildTreeLocked = async () => calls.push(['pull', state.syncObjects]);
      renderWebSyncConflicts = () => calls.push(['render']);
      state.outbox = { A: { id: 'A' }, B: { id: 'B' } };
      state.syncConflicts = { A: { local_object: { id: 'A' } } };
      state.syncObjects = { A: {} };
      await discardWebConflictedChanges(['A']);
      return { calls, dirty: Object.keys(state.outbox), conflicts: Object.keys(state.syncConflicts) };
    })()"""
    result = _run(_function("discardWebConflictedChanges"), script)
    assert result == {
        "calls": [["save", ["B"], []], ["show", "A"], ["pull", None], ["render"]],
        "dirty": ["B"],
        "conflicts": [],
    }


def test_conflict_banner_offers_the_server_version():
    script = """(() => {
      const made = [];
      const node = tag => ({ tag, children: [], append(...c) { this.children.push(...c); },
        replaceChildren() { this.children = []; }, addEventListener() {}, remove() {} });
      document.getElementById = () => null;
      document.createElement = tag => { const n = node(tag); made.push(n); return n; };
      document.body = { appendChild() {} };
      t = key => key;
      oversizedQueuedObjects = () => [];
      state.syncConflicts = { A: { local_object: { id: 'A', version: 2 }, server_object: { version: 3 } } };
      renderWebSyncConflicts();
      return made[0].children.map(c => c.textContent);
    })()"""
    labels = _run(_function("renderWebSyncConflicts"), script)
    assert "sync.use_server" in labels


# ── the clipboard is cleared after pasting in another app ──

def test_clipboard_clear_refused_without_focus_is_retried_when_focus_returns():
    script = """(async () => {
      const secret = 'hunter2';
      let clip = secret, focused = false;
      const clipboard = {
        readText: async () => { if (!focused) throw new Error('Document is not focused'); return clip; },
        writeText: async v => { if (!focused) throw new Error('Document is not focused'); clip = v; },
      };
      const guard = { value: secret, focusLost: true, pendingClear: null };
      await clearClipboardIfUnchanged(secret, clipboard, guard);  // timer fires while away
      const whileAway = clip;
      focused = true;                                            // user comes back
      await retryPendingClipboardClear(guard, clipboard);
      return { whileAway, after: clip, pending: guard.pendingClear };
    })()"""
    source = _function("clearClipboardIfUnchanged") + "\n" + _function("retryPendingClipboardClear")
    assert _run(source, script) == {"whileAway": "hunter2", "after": "", "pending": None}


def test_retry_after_focus_never_clears_content_another_app_copied():
    script = """(async () => {
      let clip = 'from another app';
      const clipboard = { readText: async () => clip, writeText: async v => { clip = v; } };
      const guard = { value: 'hunter2', focusLost: true, pendingClear: 'hunter2' };
      await retryPendingClipboardClear(guard, clipboard);
      return { clip, pending: guard.pendingClear };
    })()"""
    source = _function("clearClipboardIfUnchanged") + "\n" + _function("retryPendingClipboardClear")
    assert _run(source, script) == {"clip": "from another app", "pending": None}
