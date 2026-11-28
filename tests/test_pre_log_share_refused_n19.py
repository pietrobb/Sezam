"""R16-N19 (capability review run 638): a share a server without its log took
alone, that the log then will not take, is re-keyed away.

The two replays of seed TeamLogMachine@32 were removed with ROOT_CAUSE_PLAN
S6.1: the machine now founds the log at the first invitation, so the seed no
longer replays; S6.2 deletes the pre-log grant they drove and S6.3 a log-less
server's acceptance of a share.
"""
from sezam.vault import pending_states


class _Db:
    """The calls pending_states makes: meta, and whether a key or a node on it exists."""

    def __init__(self):
        self.meta, self.deks, self.nodes = {}, set(), set()

    def get_meta_json(self, key):
        return self.meta.get(key)

    def set_meta_json(self, key, value):
        self.meta[key] = value

    def fetchone(self, sql, args):
        return 1 if args[0] in (self.deks if "FROM deks" in sql else self.nodes) else None


def test_a_leak_note_is_kept_while_its_key_is_known():
    """Capability review runs 642/652: a note is not lost with the next note,
    and it names its key for the re-key while any folder here, a deleted one
    too, is on it."""
    db = _Db()
    db.deks |= {"k1", "k2"}
    pending_states.note_leaked_grant(db, "k1", "m6")
    pending_states.note_leaked_grant(db, "k2", "m7")
    assert pending_states.leaked_grant_keys(db) == {}  # no folder here on either key
    db.nodes.add("k1")  # a folder on k1, live or deleted
    assert pending_states.leaked_grant_keys(db) == {"k1": ["m6"]}
    db.deks.discard("k2")
    pending_states.note_leaked_grant(db, "k1", "m8")
    assert db.meta[pending_states.LEAKED_GRANTS_META] == {"k1": ["m6", "m8"]}
