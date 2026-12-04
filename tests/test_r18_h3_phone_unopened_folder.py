"""Review f474fc4 R18-H3 (goal #514), phone: work queued below a folder
another device deleted, whose key the phone cannot open, stayed queued for
good with nothing naming it or dropping it (the desktop has 'sezam
discard-unopened', 20e0024). The revive now keeps those folders, Settings
names them and its tile drops the work queued in them (and in queued folders
below them). Runs mobile/test/r18_h3_phone_unopened_folder_test.dart
(flutter; no server needed).
"""

from __future__ import annotations

PHONE_TEST = "test/r18_h3_phone_unopened_folder_test.dart"


def test_phone_names_and_drops_work_in_an_unopened_deleted_folder(tmp_path):
    from tests.test_cross_client_password_change import _phone

    _phone("http://127.0.0.1:9", tmp_path, {}, {}, PHONE_TEST)
