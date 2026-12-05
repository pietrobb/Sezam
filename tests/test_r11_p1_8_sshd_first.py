"""R11-P1-8 (review 11 of de4a8891): the AI account's sshd block comes first.

The block was appended at the end of sshd_config and checked with one
'sshd -T' for 127.0.0.1. sshd takes the first value it reads, so an earlier
'Match Address 10.0.0.0/8' kept authorized_keys and forwarding for remote
logins while the check passed. The block now lives in its own file that the
first line of sshd_config includes (closed with 'Match all'), 'sshd -T' runs
for a local, a remote IPv4 and a remote IPv6 address, and
PermitUserEnvironment (global only) must be no.
"""

# ruff: noqa: F811  (pytest fixture imported from the S3b tests)

from __future__ import annotations

import pytest

from sezam.mcp.host_setup import host_setup_script
from tests.test_ai_s3b_host_setup import _entry, ca_pem  # noqa: F401  (fixture)
from tests.test_r17_ai_host_setup_a2 import USER, _call, _function, needs_sh
from tests.test_review9_ai_host_setup_sudo_target import _run

CONF = f"/etc/ssh/sezam_ai_{USER}.conf"


def test_the_block_is_its_own_file_closed_with_match_all(ca_pem):
    script = host_setup_script(_entry(ca_pem), "p")
    start = script.index(f"cat > {CONF} <<'SEZAM_EOF'")
    block = script[start:script.index("\nSEZAM_EOF", start)].splitlines()[1:]

    assert block[0] == f"# sezam-ai-host-setup {USER}"
    assert block[1] == f"Match User {USER}"
    assert block[-1] == "Match all"
    assert "    AuthorizedKeysFile none" in block
    assert ">> /etc/ssh/sshd_config" not in script
    call = _call(script, "sezam_sshd_include")
    assert call == f"sezam_sshd_include /etc/ssh/sshd_config {CONF}"
    assert script.index(call) < script.index("sshd -t") < script.index(_call(script, "sezam_sshd_effective"))


@needs_sh
def test_the_include_is_the_first_line_and_written_once(ca_pem):
    function = _function(host_setup_script(_entry(ca_pem), "p"), "sezam_sshd_include")
    body = (
        'd=$(mktemp -d); c="$d/sshd_config"\n'
        "printf '%s\\n' 'Include /etc/ssh/sshd_config.d/*.conf' 'Match Address 10.0.0.0/8' "
        "'    AuthorizedKeysFile .ssh/authorized_keys' > \"$c\"\n"
        f'sezam_sshd_include "$c" {CONF}\n'
        f'sezam_sshd_include "$c" {CONF}\n'
        'cat "$c"\n'
    )
    result = _run(function, body)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.splitlines() == [
        f"Include {CONF}",
        "Include /etc/ssh/sshd_config.d/*.conf",
        "Match Address 10.0.0.0/8",
        "    AuthorizedKeysFile .ssh/authorized_keys",
    ]


def _sshd_stub(applied: str, remote: str | None = None) -> str:
    """sshd -T that prints ``applied`` (``remote`` for the address 192.0.2.1)."""
    remote = applied if remote is None else remote
    return (
        'sshd() { case "$*" in '
        f"*addr=192.0.2.1*) for l in {remote}; do printf '%s\\n' \"$l\"; done;; "
        f"*) for l in {applied}; do printf '%s\\n' \"$l\"; done;; esac; }}\n"
    )


@needs_sh
def test_the_check_asks_sshd_for_remote_addresses_and_permituserenvironment(ca_pem):
    script = host_setup_script(_entry(ca_pem), "p")
    function, call = _function(script, "sezam_sshd_effective"), _call(script, "sezam_sshd_effective")
    assert "'permituserenvironment no'" in call
    applied = " ".join(call.split(" ")[2:])

    ok = _run(function, _sshd_stub(applied) + call)
    assert ok.returncode == 0, ok.stdout + ok.stderr

    # An earlier 'Match Address' keeps authorized_keys for a remote login.
    keys = applied.replace("'authorizedkeysfile none'", "'authorizedkeysfile .ssh/authorized_keys'")
    remote = _run(function, _sshd_stub(applied, keys) + call)
    assert remote.returncode != 0
    assert "authorizedkeysfile none" in remote.stderr

    # PermitUserEnvironment yes: the account's ~/.ssh/environment sets LD_PRELOAD.
    env = _run(function, _sshd_stub(applied.replace("'permituserenvironment no'", "'permituserenvironment yes'")) + call)
    assert env.returncode != 0
    assert "permituserenvironment no" in env.stderr


@pytest.mark.parametrize("addr", ["addr=127.0.0.1", "addr=192.0.2.1", "addr=2001:db8::1"])
def test_every_address_is_asked(ca_pem, addr):
    function = _function(host_setup_script(_entry(ca_pem), "p"), "sezam_sshd_effective")
    assert addr in function
