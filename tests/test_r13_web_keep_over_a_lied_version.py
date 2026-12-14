"""N4 review 6 B1: "Keep my changes" over a version a refusal lied about (real server).

The version and hash a 409 reply names (PushObjectResult.server_version,
.server_payload_hash) are unsigned. Keep put the queued change one above that
version, on it, with no bound: one lied reply naming 2^31-1, then the user's
Keep, queued a write at 2^31. The server's schema takes no version above
2^31-1 (SyncObject.version, .base_version) nor a malformed base hash, so it
refused that write (HTTP 422) on every Retry, also once honest again. No
longer a conflict, the banner offered neither "Use the server's version" nor
Keep, and Retry stopped there, so a later offline edit of another item never
went out either. On a32f7f5 (no Keep) the same lie left an ordinary conflict.

Now a version the server cannot hold is no base and raises no floor, a write
above the top version is not sealed, and a malformed hash is no base hash:
the conflict stays with its ways out, nothing the server refuses for good is
queued, and the rest of the queue goes out. Once the server is honest, Keep
puts the change on top (under the folder's current key, which the removed
member does not get); where the lie raised the page's floor to the top
version (it never signs a second copy of a version it has seen named), "Use
the server's version" is the way out.
"""

from __future__ import annotations

import re

import pytest

from tests.test_integration_client_server import _client, _entry_value, server  # noqa: F401
from tests.test_r13_web_rebase_over_rekey import (
    OFFLINE,
    _bob_gets_nothing,
    _queue_edit,
    _real_edit,
    _remove_bob,
    _server_entry_dek,
    _server_object,
    _shared,
)
from tests.test_review_web import pytestmark  # noqa: F401

# The field of the server's row a 409 reply names, and the lie it names once.
LIES = {
    "top_version": ("version", 2**31 - 1),
    "version_above_the_top": ("version", 2**31 + 5),
    "negative_version": ("version", -1),
    "malformed_hash": ("payload_hash", "zz"),
    # Review 7 (D14): hex, but not a SHA-256 (63 characters): no base hash either.
    "short_hash": ("payload_hash", "a" * 63),
}


# What the page shows for a write the server refuses for good: HTTP 422 (a
# version or base hash outside its schema) or 426 (a base by version only).
FOR_GOOD = re.compile(r"\bHTTP 42[26]\b|no longer accepts")


def _no_refusal_for_good(step):
    assert not FOR_GOOD.search(str(step["error"] or "")), step
    assert not any(FOR_GOOD.search(str(alert)) for alert in step["alerts"]), step


@pytest.mark.parametrize("lie", sorted(LIES))
def test_a_lied_refusal_never_makes_keep_unsendable(server, tmp_path, lie):  # noqa: F811
    url, db = server
    laptop, alice, _alice_id, bob_id, folder, entry, old_dek, tab = _shared(url, tmp_path)
    other = laptop.create_entry(folder, "db", [{"key": "password", "value": "d1", "sensitive": True}])
    assert _client(laptop, url).push()["conflicts"] == []
    try:
        assert tab.do("refresh")["error"] is None
        _queue_edit(tab, entry, "web-edit")
        _real_edit(laptop, url, entry)
        desk, new_dek = _remove_bob(laptop, url, folder, old_dek, bob_id)
        assert tab.do("refresh")["view"]["conflicts"] == [entry]
        # One Retry meets a 409 reply that lies about the server's copy.
        row = _server_object(db, entry)
        field, value = LIES[lie]
        honest = row[field]
        row[field] = value
        lied = tab.do("retry")
        row[field] = honest  # the server is honest from here on
        assert lied["view"]["conflicts"] == [entry], lied
        kept = tab.do("keep_mine", confirm=True)
        _no_refusal_for_good(kept)
        # Another item's offline edit queued after it goes out with Retry.
        saved = tab.do("save_object", mode="entry", id=other,
                       fields=[{"key": "password", "value": "d2-web"}], fail=OFFLINE)
        assert other in saved["view"]["dirty"], saved
        retried = tab.do("retry")
        _no_refusal_for_good(retried)
        assert other not in retried["view"]["dirty"], retried
        if entry in retried["view"]["conflicts"]:
            # Still a conflict: its ways out are offered; Keep again.
            assert retried["keep_offered"] and retried["view"]["dirty"] == [entry], retried
            kept = tab.do("keep_mine", confirm=True)
            _no_refusal_for_good(kept)
        if lie == "top_version":
            # The page saw 2^31-1 named: Keep cannot go above it, the conflict
            # stays, and "Use the server's version" is the way out.
            assert kept["view"]["conflicts"] == [entry] and kept["view"]["dirty"] == [entry], kept
            used = tab.do("use_server")
            assert used["error"] is None, used
            assert not used["view"]["conflicts"] and not used["view"]["dirty"], used
            expected = "desk-edit"
        else:
            assert not kept["view"]["conflicts"] and not kept["view"]["dirty"], kept
            expected = "web-edit"
    finally:
        tab.kill()
    row = _server_object(db, entry)
    assert 0 <= row["version"] < 2**31 - 1, row["version"]
    assert _server_entry_dek(db, entry) == new_dek
    _bob_gets_nothing(db, bob_id, new_dek)
    desk.pull()
    assert _entry_value(laptop, "Ops", "vpn", "password") == expected
    assert _entry_value(laptop, "Ops", "db", "password") == "d2-web"
    _client(alice, url).pull()
    assert alice.get_field_value(entry, "password") == expected
    laptop.lock()
    alice.lock()
