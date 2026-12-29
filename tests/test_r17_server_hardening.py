"""Review 10 (c02cc47) section 5: two server settings that were open.

* SEZAM_HMAC_SECRET had no minimum length: any non-empty value started the
  server, and the HMAC keyed with it hashes client IPs and derives the fake
  salts of unknown usernames (a short secret can be brute-forced from them).
  The README asks for at least 32 bytes; now the server does too.
* /docs, /redoc and /openapi.json were served: the whole API, every route
  and schema, to anyone who asks. No client uses them.
"""

from __future__ import annotations

import os
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from server.app import config
from server.app.config import ServerConfig


@pytest.mark.parametrize("secret", ["", "   ", "x", "short-secret", "y" * 31, "\u00e9" * 15])
def test_a_short_hmac_secret_stops_the_server(secret):
    """Before the database is opened: nothing in it is touched."""
    with patch.dict(os.environ, {"SEZAM_HMAC_SECRET": secret}):
        with pytest.raises(ValueError, match="at least 32 bytes"):
            ServerConfig.from_env()


def test_a_long_enough_secret_starts_it():
    assert getattr(config, "MIN_HMAC_SECRET_BYTES", None) == 32
    with patch.dict(os.environ, {"SEZAM_HMAC_SECRET": "z" * 32}):
        assert ServerConfig.from_env().hmac_server_secret == "z" * 32


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"])
def test_the_api_description_is_not_served(path):
    from server.app.main import app

    response = TestClient(app).get(path)  # no lifespan: only the routing is asked
    assert response.status_code == 404
