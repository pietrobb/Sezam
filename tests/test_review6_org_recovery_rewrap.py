"""Review d615826 (server): re-storing the same org recovery key skipped the
password check, so a stolen identity key alone replaced the blob the shares
open. Without the password the server now wants the recovery key's own
signature; the desktop signs the same bytes the server checks. (The page signed them
to finish a recovery it had half done; since step 3.1 its new wrap goes with the
new password, in one request.)"""

from __future__ import annotations

import os

from nacl.signing import SigningKey, VerifyKey

from server.app.routers.recovery import org_recovery_rewrap_message as server_message
from sezam.vault.key_rotation import org_recovery_rewrap_message as desktop_message


def test_rewrap_signature_verifies_on_the_server():
    key = SigningKey(os.urandom(32))
    wrapped = os.urandom(72)
    user_id = "01JABCDEFGHJKMNPQRSTVWXYZ0"
    expected = server_message(user_id, 7, 2, 3, wrapped)
    assert expected == desktop_message(user_id, 7, 2, 3, wrapped)
    VerifyKey(bytes(key.verify_key)).verify(expected, key.sign(desktop_message(user_id, 7, 2, 3, wrapped)).signature)
