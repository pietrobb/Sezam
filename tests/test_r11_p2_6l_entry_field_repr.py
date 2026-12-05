"""Review 11 part 5.6 (R11-P2-6l, desktop E5): a field's value is not in its
repr.

EntryField is a dataclass, and its generated repr printed every attribute,
the password included: a log line, a pytest failure or a traceback with the
field in a local printed the secret in clear."""

from __future__ import annotations

from sezam.models import EntryData, EntryField


def test_the_value_is_not_in_the_repr():
    field = EntryField(key="password", value="hunter2-secret", sensitive=True)
    assert "hunter2-secret" not in repr(field)
    assert "password" in repr(field)


def test_nor_in_the_repr_of_the_entry_data():
    entry = EntryData(fields=[EntryField(key="pin", value="8641", sensitive=True)])
    assert "8641" not in repr(entry)
