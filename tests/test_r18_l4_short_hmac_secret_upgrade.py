"""R18-L4 (review f474fc4): a short SEZAM_HMAC_SECRET on upgrade.

303bce1 made the server refuse to start with a secret under 32 bytes. A
server that already ran with a shorter one stopped starting after the
upgrade, and replacing the secret is not free: pending challenges, the
owners' trusted networks, the address limits and the fake salts of unknown
names all change. A new installation still needs 32 bytes; a database that
already has accounts starts, with a warning that says how to replace it.
"""

from __future__ import annotations

import logging
import os
from unittest.mock import patch

import pytest

from server.app.config import MIN_HMAC_SECRET_BYTES, ServerConfig, require_hmac_secret

SHORT = "an-old-16-b-key!"


def test_the_config_of_an_upgraded_server_loads_with_its_short_secret():
    with patch.dict(os.environ, {"SEZAM_HMAC_SECRET": SHORT}):
        assert ServerConfig.from_env().hmac_server_secret == SHORT


def test_a_new_installation_still_needs_32_bytes():
    with pytest.raises(ValueError, match=f"at least {MIN_HMAC_SECRET_BYTES} bytes"):
        require_hmac_secret(ServerConfig(hmac_server_secret=SHORT), has_accounts=False)


def test_a_server_with_accounts_starts_and_says_how_to_replace_it(caplog):
    with caplog.at_level(logging.WARNING, logger="server.app.config"):
        require_hmac_secret(ServerConfig(hmac_server_secret=SHORT), has_accounts=True)
    text = caplog.text
    assert "SEZAM_HMAC_SECRET" in text and f"{MIN_HMAC_SECRET_BYTES} bytes" in text
    assert "trusted networks" in text  # what replacing it costs


def test_a_long_secret_says_nothing(caplog):
    with caplog.at_level(logging.WARNING, logger="server.app.config"):
        require_hmac_secret(ServerConfig(hmac_server_secret="z" * 32), has_accounts=False)
        require_hmac_secret(ServerConfig(hmac_server_secret="z" * 32), has_accounts=True)
    assert caplog.text == ""
