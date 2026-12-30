"""Builds tests/vectors/key_store.json (core/src/key_store.rs held_key_use; plan WP2,
review C5/C7). Run ``python -m tests.key_store_vectors`` to write the file;
never regenerate it to make a client pass.

The binding a kept key is used under is (genesis, folder, author) of the
folder.key record that named it when it was kept; never its generation
(review C5c). An unbound own key (created here, or opened by this KEK) the
log names by this account opens (review C5a: its binding is written once).
A quarantined row never opens (T-KS4); a fork author under the honest log is
inert (T-KS3).
"""

from __future__ import annotations

import json
from pathlib import Path

PATH = Path(__file__).parent / "vectors" / "key_store.json"


def _bound(source="envelope", genesis="G1", folder="F1", author="ADM", state="held"):
    return {"source": source, "genesis": genesis, "folder": folder, "author": author, "state": state}


def _unbound(source="kek", state="held"):
    return {"source": source, "genesis": None, "folder": None, "author": None, "state": state}


def _named(genesis="G1", folder="F1", author="ADM", may_use=True):
    return {"genesis": genesis, "folder": folder, "author": author, "may_use": may_use}


OPEN = {"use": "open"}
QUARANTINED = {"use": "quarantined"}


def _inert(reason: str) -> dict:
    return {"use": "inert", "reason": reason}


NOT_CONFIRMED = _inert("the log that named it is not the confirmed one")
NOT_HELD = _inert("the confirmed log does not let this account hold it")
UNBOUND = _inert("kept before the log named it, and the log names another author")
OTHER = _inert("kept under another record than the one the confirmed log has")

CASES = [
    ("personal_key_opens", _unbound("kek"), None, OPEN),
    ("personal_created_key_opens", _unbound("created"), None, OPEN),
    ("personal_archive_key_opens", _unbound("archive"), None, OPEN),
    ("bound_key_the_log_no_longer_names_is_inert", _bound(), None, NOT_CONFIRMED),
    ("bound_kek_key_the_log_no_longer_names_is_inert", _bound("kek", author="ME"), None, NOT_CONFIRMED),
    ("named_key_under_its_record_opens", _bound(), _named(), OPEN),
    ("named_key_the_log_does_not_let_hold_is_inert", _bound(), _named(may_use=False), NOT_HELD),
    ("fork_author_under_honest_log_is_inert_tks3", _bound(author="FORMER"), _named(author="ADM"), OTHER),
    ("other_genesis_is_inert_c18", _bound(genesis="G0"), _named(genesis="G1"), OTHER),
    ("other_folder_is_inert", _bound(folder="F2"), _named(folder="F1"), OTHER),
    ("own_created_key_the_log_names_by_this_account_opens_c5a", _unbound("created"), _named(author="ME"), OPEN),
    ("own_kek_key_the_log_names_by_this_account_opens_c5a", _unbound("kek"), _named(author="ME"), OPEN),
    ("own_created_key_the_log_names_by_another_author_is_inert", _unbound("created"), _named(), UNBOUND),
    ("unbound_envelope_key_the_log_names_is_inert", _unbound("envelope"), _named(author="ME"), UNBOUND),
    ("unbound_import_key_the_log_names_is_inert", _unbound("import"), _named(author="ME"), UNBOUND),
    ("own_key_named_but_not_held_is_inert", _unbound("created"), _named(author="ME", may_use=False), NOT_HELD),
    ("quarantined_personal_tks4", _unbound("kek", "quarantined"), None, QUARANTINED),
    ("quarantined_named_matching_tks4", _bound(state="quarantined"), _named(), QUARANTINED),
    ("quarantined_named_not_held_tks4", _bound(state="quarantined"), _named(may_use=False), QUARANTINED),
]

REFUSED = [
    ("half_binding", {"source": "kek", "genesis": "G1", "folder": None, "author": None, "state": "held"}),
    ("unknown_source", _unbound("server")),
    ("unknown_state", _unbound("kek", "inert")),
]


def vectors() -> dict:
    return {
        "about": "R1 (plan WP2, review C5/C7): whether a key this device kept in its append-only "
        "key_store may open what it sealed (core/src/key_store.rs held_key_use). The desktop "
        "(src/sezam/vault/key_store.py) asks the core and runs these cases; the page and the phone "
        "take them with WP8/WP10. The binding is (genesis, folder, author) of the folder.key record "
        "that named the key, never its generation.",
        "cases": [
            {"name": name, "entry": entry, "named": named, "user": "ME", "expect": expect}
            for name, entry, named, expect in CASES
        ],
        "refused": [{"name": name, "entry": entry, "named": None, "user": "ME"} for name, entry in REFUSED],
    }


def main() -> None:
    PATH.write_text(json.dumps(vectors(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
