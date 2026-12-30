"""The second look at open questions (package 3.2; vault/second_pass.py).

The pull decides by number and hash, and only the texts show that nothing is to
be asked: the server's copy says what was typed here, or it says what the
change was made on and only its key or number is new. Everything else stays a
question, and this look asks none and answers none for a writer the log refuses.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from sezam import key_vouchers
from sezam.crypto.aead import BlobKind, encrypt
from sezam.models import new_ulid, ulid_to_bytes
from sezam.vault import oplock, outbox, pending_states, queued_base, second_pass
from sezam.vault.own_text import opened, unsent_row
from sezam.vault.sync_writers import REFUSED_COPIES_META
from tests.test_integration_client_server import _client, server  # noqa: F401  (fixture)
from tests.test_only_a_pull_ends_an_unsent_edit import two  # noqa: F401  (fixture)
from tests.test_only_the_sender_gives_the_key import _typed, _value, team  # noqa: F401  (fixture)
from tests.test_rekey_rebase_review8 import _server_object


class Question:
    """An item typed on here (it says ``mine``, made on ``before``), and the
    server's newer copy of it, which a question is open about."""

    def __init__(self, url, vault, item):
        self.vault, self.db, self.item = vault, vault.db, item
        self.client = _client(vault, url)
        self.client._equivocations = []
        vault.update_entry(item, fields=_typed("typed here"))
        row = unsent_row(self.db, item)
        self.base = (row["base_version"], row["base_hash"])
        self.parent = row["parent"]
        made_from = queued_base.made_from(self.db, item, self.base)
        self.mine = opened(vault.dek_mgr, item, row)
        self.before = opened(vault.dek_mgr, item, made_from)

    def copy(self, text, key_id=None, key=None, **other):
        """A copy of the server's that says ``text`` ({kind: bytes})."""
        key_id, key = key_id or self.mine.dek_id, key or self.mine.dek
        version = other.get("version", self.base[0] + 3)
        blobs = [encrypt(text[kind], key, ulid_to_bytes(key_id), ulid_to_bytes(self.item),
                         version=version - other.get("is_deleted", 0), blob_kind=kind)
                 for kind in (BlobKind.ENTRY_META, BlobKind.ENTRY_DATA)]
        payload = len(blobs[0]).to_bytes(4, "big") + blobs[0] + blobs[1]
        return {"id": self.item, "object_type": "entry", "version": version, "parent_ref": self.parent,
                "is_deleted": 0, "payload": payload, "payload_hash": hashlib.sha256(payload).hexdigest(), **other}

    def looked_at(self, copy):
        with self.db.transaction():
            self.client._record_pull_conflict(copy, copy["payload"], 2)
            second_pass.answer_what_says_the_same(self.client)
        return self

    @property
    def asked(self):
        return [r["object_id"] for r in self.db.fetchall("SELECT object_id FROM sync_conflicts")] == [self.item]

    @property
    def row(self):
        return dict(self.db.fetchone("SELECT * FROM entries WHERE id = ?", (self.item,)))

    @property
    def unsent(self):
        return self.item in outbox.queued_ids(self.db, "entries")


@pytest.fixture
def q(two):  # noqa: F811
    url, laptop, _phone, entry = two
    return Question(url, laptop, entry)


def _written_otherwise(text):
    return {kind: json.dumps(dict(reversed(json.loads(plain).items())), indent=1).encode() for kind, plain in text.items()}


def _with_more(text, **more):
    return {**text, BlobKind.ENTRY_META: json.dumps({**json.loads(text[BlobKind.ENTRY_META]), **more}).encode()}


@pytest.mark.parametrize("as_written", [dict, _written_otherwise])
def test_a_copy_that_says_what_was_typed_here_has_arrived(q, as_written):
    theirs = q.copy(as_written(q.mine.text))
    q.looked_at(theirs)
    assert not q.asked and not q.unsent and _value(q.vault, q.item) == "typed here"
    assert q.row["version"] == theirs["version"]


def test_the_same_text_under_another_key_has_arrived_too_and_is_the_only_one_of_its_number(q):
    """Two devices bring one item back, each under the key it has. The number this one sent its own under was
    taken by the other: noted on as sent, a server that is restored later would be asked about it."""
    folder = q.vault.create_node("Another of mine")
    key_id = q.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    theirs = q.copy(q.mine.text, key_id=key_id, key=q.vault.dek_mgr.unlock_dek(key_id))
    q.db.execute("INSERT INTO object_sent_version (object_id, version, payload_hash) VALUES (?, ?, ?)",
                 (q.item, theirs["version"], "0" * 64))
    q.looked_at(theirs)
    assert not q.asked and not q.unsent
    assert not q.client._own_sent_version(q.item, theirs["version"], "0" * 64)


@pytest.mark.parametrize("as_written", [dict, _written_otherwise])
def test_a_copy_that_says_what_the_change_was_made_on_becomes_its_base(q, as_written):
    theirs, before = q.copy(as_written(q.before.text)), q.row
    q.looked_at(theirs)
    assert not q.asked and q.unsent and _value(q.vault, q.item) == "typed here"
    after = q.row
    assert (after["base_version"], after["base_hash"]) == (theirs["version"], theirs["payload_hash"])
    assert {k: after[k] for k in after if not k.startswith("base_")} == {
        k: before[k] for k in before if not k.startswith("base_")}  # nothing is sealed or numbered here
    # And it is the copy the change is made on from now: a delete carries it.
    assert queued_base.made_from(q.db, q.item, (theirs["version"], theirs["payload_hash"]))["version"] == theirs["version"]


@pytest.mark.parametrize("says", ["mine", "before"])
@pytest.mark.parametrize("other", [
    {"more": {"a_later_program": 1}}, {"more": {"modified_at": 1}}, {"parent_ref": "elsewhere"}, {"is_deleted": 1}])
def test_a_copy_that_differs_in_anything_stays_a_question(q, says, other):
    text = _with_more(getattr(q, says).text, **other.get("more", {}))
    assert json.loads(text[BlobKind.ENTRY_META])["name"] == "db01"
    folder = {"parent_ref": q.vault.create_node("Another")} if "parent_ref" in other else {}
    theirs = q.copy(text, **{k: v for k, v in other.items() if k == "is_deleted"}, **folder)
    before = q.row
    q.looked_at(theirs)
    assert q.asked and q.unsent and q.row == before


@pytest.mark.parametrize("says", ["mine", "before"])
@pytest.mark.parametrize("why", [
    "a newer copy was refused", "a newer copy is held back", "another copy of that number", "a waiting re-key",
    "it is the base", "it does not open"])
def test_only_the_newest_copy_the_pull_took_answers_a_question(q, says, why):
    theirs = q.copy(getattr(q, says).text)
    if why == "a newer copy was refused":
        q.db.set_meta_json(REFUSED_COPIES_META, {q.item: [theirs["version"] + 1, "0" * 64]})
    elif why == "a newer copy is held back":
        q.db.set_meta_json(pending_states.KEY_CHANGE_HELD_META, {q.item: {"version": theirs["version"] + 1}})
    elif why == "another copy of that number":
        q.client._equivocations = [{"id": q.item}]
    elif why == "a waiting re-key":
        with oplock.exclusive(q.db.path):
            pending_states.set_rekey_batch(q.db, {"object_ids": [q.item], "dek_map": {}})
    elif why == "it is the base":  # sync_held_edits asks those on purpose
        q.db.execute("UPDATE entries SET base_version = ?, base_hash = ? WHERE id = ?",
                     (theirs["version"], theirs["payload_hash"], q.item))
    else:
        theirs = q.copy(getattr(q, says).text, key_id=new_ulid(), key=bytes(range(32)))
    before = q.row
    q.looked_at(theirs)
    assert q.asked and q.unsent and q.row == before


@pytest.mark.parametrize("why", ["none is kept", "it is not the base", "its folder is not known"])
def test_a_change_whose_first_copy_is_not_known_keeps_its_question(q, why):
    held = json.loads(q.db.get_meta(queued_base.PREFIX + q.item))
    if why == "none is kept":
        q.db.execute("DELETE FROM vault_meta WHERE key = ?", (queued_base.PREFIX + q.item,))
    elif why == "it is not the base":
        q.db.set_meta_json(queued_base.PREFIX + q.item, {**held, "version": held["version"] + 1})
    else:  # a pull hung it below the root
        q.db.set_meta_json(queued_base.PREFIX + q.item, {**held, "parent": q.db.get_meta("root_node_id")})
        q.parent = q.db.get_meta("root_node_id")
    q.looked_at(q.copy(q.before.text))
    assert q.asked and q.unsent


@pytest.mark.parametrize("key_of, asked", [("the same folder", False), ("another shared folder", True),
                                           ("my private folder", True)])
def test_a_copy_for_other_readers_is_not_the_one_the_change_was_made_on(team, key_of, asked):  # noqa: F811
    """The fourth condition: whoever put Bob's text under another folder's key
    (or an own one) gave it other readers; that is no mere new key."""
    t = team
    other = t.admin.create_node("Other", parent_id=t.admin.db.get_meta("root_node_id"))
    assert t.client.push()["conflicts"] == []
    from tests.test_integration_client_server import _share_with_logged_member

    _share_with_logged_member(t.url, t.admin, t.bob_id, other, "read")
    question = Question(t.url, t.admin, t.x)
    folder = {"the same folder": t.ops, "another shared folder": other, "my private folder": t.mine}[key_of]
    key_id, key = t.key(t.admin, folder)
    question.looked_at(question.copy(question.before.text, key_id=key_id, key=key))
    assert question.asked is asked and question.unsent and _value(t.admin, t.x) == "typed here"


@pytest.mark.parametrize("of, asked", [("mine", False), ("another account's", True)])
def test_between_private_keys_only_my_own_are_one_place(q, of, asked):
    """The fourth condition where no shared folder is: my own private keys count as one."""
    folder = q.vault.create_node("Another of mine")
    key_id = q.db.fetchone("SELECT dek_id FROM nodes WHERE id = ?", (folder,))["dek_id"]
    if of != "mine":
        q.db.set_meta_json("foreign_dek_ids", [key_id])
    q.looked_at(q.copy(q.before.text, key_id=key_id, key=q.vault.dek_mgr.unlock_dek(key_id)))
    assert q.asked is asked and q.unsent


@pytest.mark.parametrize("says", ["mine", "before"])
def test_a_writer_the_log_refuses_ends_and_moves_nothing(team, server, says):  # noqa: F811
    """The third condition holds because the pull never asks about such a copy:
    Carol only reads Ops, and the server serves a copy she signed."""
    t, db = team, server[1]
    question = Question(t.url, t.admin, t.x)
    forged = question.copy(getattr(question, says).text)
    served = _server_object(db, t.x)
    signature = t.carol.keypair.to_nacl_signing_key().sign(key_vouchers.signed_message(
        t.x, "entry", forged["parent_ref"], None, 0, forged["version"], forged["payload_hash"])).signature
    counter = db._storage["commit_counter"][0]
    served.update({k: forged[k] for k in ("payload", "payload_hash", "version")}, signature_user_id=t.carol_id,
                  commit_seq=counter["next_seq"], client_signature=(
                      signature if isinstance(served["client_signature"], (bytes, bytearray)) else signature.hex()))
    counter["next_seq"] += 1
    before = question.row
    t.client.pull()
    assert t.x in t.admin.db.get_meta_json(REFUSED_COPIES_META)
    assert not question.asked and question.unsent and question.row == before
