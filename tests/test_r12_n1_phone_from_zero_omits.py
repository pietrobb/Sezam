"""R12-N1 (review 12 of d70aba5), phone: a list from 0 that leaves out held
objects drops nothing (mobile/test/r12_phone_from_zero_omits_test.dart).

A server answered 410 and then a list without some items and a folder; the
phone deleted them (collectedRows), though the server still held them and the
list is unsigned. They stay now and are named.
"""

from __future__ import annotations

from sezam import cli
from tests.test_cross_client_password_change import _phone
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)
from tests.test_r12_n1_from_zero_omits import start_lying

PHONE_TEST = "test/r12_phone_from_zero_omits_test.dart"


def test_the_phone_keeps_what_a_list_from_0_leaves_out(server, tmp_path):  # noqa: F811
    url, db = server
    laptop = _vault(tmp_path / "laptop", "admin")
    keep = laptop.create_node("Keep")
    laptop.create_entry(keep, "a", [{"key": "password", "value": "a", "sensitive": True}])
    hidden = laptop.create_entry(keep, "b", [{"key": "password", "value": "b1", "sensitive": True}])
    laptop.update_entry(hidden, fields=[{"key": "password", "value": "b2", "sensitive": True}])
    folder = laptop.create_node("Whole")
    inner = laptop.create_entry(folder, "c", [{"key": "password", "value": "c", "sensitive": True}])
    cli._server_connect_flow(url, laptop, PASSWORD)
    client = _client(laptop, url)
    honest = []

    def lie():
        # The server moves past the phone's checkpoint, then lies.
        laptop.create_entry(keep, "later", [{"key": "k", "value": "v"}])
        assert client.push()["accepted"]
        honest.append(start_lying(db, {hidden, folder, inner}))

    out = _phone(url, tmp_path, {"username": "admin", "password": PASSWORD}, {
        "lie": lie,
        "honest": lambda: honest.pop()(),
    }, PHONE_TEST)
    assert "All tests passed!" in out, out

    names = set((tmp_path / "phone" / "names.txt").read_text(encoding="utf-8").splitlines())
    assert {"a", "b", "c", "Whole", "later"} <= names, names
    laptop.lock()
