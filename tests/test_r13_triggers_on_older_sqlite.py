"""CI run of 86b9f2a (host job): no vault could be made or opened with an
older SQLite, such as the one of python:3.11's image.

Older SQLite (3.45 does) refuses a trigger whose body writes a table by a qualified
name ("qualified table names are not allowed on INSERT, UPDATE, and DELETE
statements within triggers"); 3.53 takes it, so the machine the change was
written on did not notice. The rule is read from the triggers an opened vault
really has, so it holds whatever SQLite runs the test.
"""

import re

from sezam.vault.crud import Vault
from tests.test_mcp_ssh import FAST_PARAMS

WRITES_QUALIFIED = re.compile(r"\b(?:INTO|UPDATE(?:\s+OR\s+\w+)?|DELETE\s+FROM)\s+\w+\s*\.\s*\w+", re.IGNORECASE)


def test_no_trigger_of_an_open_vault_writes_a_qualified_table(tmp_path):
    vault = Vault.create(tmp_path, "pw", FAST_PARAMS)
    try:
        triggers = {
            row["name"]: row["sql"]
            for schema in ("sqlite_master", "sqlite_temp_master")
            for row in vault._db.fetchall(f"SELECT name, sql FROM {schema} WHERE type = 'trigger'")
        }
    finally:
        vault.lock()
    assert {"queued_base_copy", "queued_base_copy_gone"} <= set(triggers)
    refused = {name: WRITES_QUALIFIED.findall(sql.split("BEGIN", 1)[1]) for name, sql in triggers.items()}
    assert {name: found for name, found in refused.items() if found} == {}
