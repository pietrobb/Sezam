"""Two guards of the sender (package 3.2, section 4, steps 3 to 5) that no
mutant named (review A)."""

from sezam.vault.misplaced import header_key
from tests.test_integration_client_server import server  # noqa: F401
from tests.test_only_the_sender_gives_the_key import _row, _typed, _value, requests, team  # noqa: F401


def test_a_number_that_left_this_device_carries_one_text(team, monkeypatch):  # noqa: F811
    """Three texts are signed and lost on the way, a colleague's is taken instead. The next
    text gets a number above all of them. Kills: queued_base.number_above_all without the
    numbers in object_sent_version."""
    t, seen, lost = team, {}, [True]
    real = t.client._request

    def request(method, path, body=None, **kwargs):
        for obj in (body or {}).get("objects") or [] if isinstance(body, dict) else []:
            if obj.get("id") == t.x and "payload" in obj:
                seen.setdefault(obj["version"], set()).add(obj["payload_hash"])
                if lost[0]:
                    raise RuntimeError("no connection")
        return real(method, path, body, **kwargs)

    monkeypatch.setattr(t.client, "_request", request)
    for text in ("a", "b", "c"):
        t.admin.update_entry(t.x, fields=_typed(text))
        try:
            t.client.push()
        except RuntimeError:
            pass
    t.bob.update_entry(t.x, fields=_typed("Bob's"))
    assert t.bobs.push()["conflicts"] == []
    lost[0] = False
    t.client.pull()
    t.client.resolve_conflict(t.x, "server")
    t.admin.update_entry(t.x, fields=_typed("d"))
    assert t.client.push()["conflicts"] == []
    assert len(seen) == 4 and all(len(texts) == 1 for texts in seen.values())
    t.bobs.pull()
    assert _value(t.bob, t.x) == "d"


def test_a_private_text_does_not_take_the_key_of_a_shared_folder(team, requests):  # noqa: F811
    """The key it was typed under is no folder's any more, and the folder it
    lies in is bound to a shared folder's key on this device (written here by
    hand). It waits. Kills: SendKeys._private without the look into the log."""
    t = team
    t.admin.update_entry(t.own, fields=_typed("private"))
    lies = header_key(_row(t.admin, t.own)["encrypted_meta"])
    t.admin.db.execute("UPDATE nodes SET dek_id = ? WHERE id = ?", (t.key(t.admin, t.ops)[0], t.mine))
    t.admin.db.execute("UPDATE deks SET node_id = NULL WHERE id = ?", (lies,))
    requests.clear()

    assert t.own in t.client.push()["reseal_waits"]

    assert t.own not in {obj["id"] for obj in requests}
    assert _value(t.admin, t.own) == "private"
