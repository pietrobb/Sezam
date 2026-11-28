"""Review 10 A2 (R17-R9c, AI broker): the web root and sshd of 'ai-host-setup'.

The web root is made group-writable for the AI account, and it could be
/var/spool/cron (root's crontab), /var/lib, /var/log or another account's
home (its shell startup files). Now those are refused, before the script is
printed and on the host after resolving symlinks. The account's Match block
had no 'AuthorizedKeysCommand none' (a key lookup program let in a key the
AI added) nor 'DisableForwarding', and nothing checked that sshd applies the
block: sshd takes the first value it reads, so an earlier Match or Include
won. The script now checks 'sshd -T' for the account before the reload.

Red on e170a96: python -m pytest -q tests/test_r17_ai_host_setup_a2.py
"""

# ruff: noqa: F811  (pytest fixture imported from the S3b tests)
from __future__ import annotations

import re

import pytest

from sezam.mcp.host_setup import HostSetupError, host_setup_script
from tests.test_ai_s3b_host_setup import _entry, ca_pem  # noqa: F401  (fixture)
from tests.test_review9_ai_host_setup_sudo_target import SH, _run, _wsl_sh

USER = "ai-web"  # the account name of _entry


def _function(script: str, name: str) -> str:
    match = re.search(rf"^({name}\(\) \{{\n.*?\n\}})$", script, re.S | re.M)
    assert match, f"the script has no {name}"
    return match.group(1)


def _call(script: str, name: str) -> str:
    match = re.search(rf"^{name} .*$", script, re.M)
    assert match, f"the script never runs {name}"
    return match.group(0)


@pytest.mark.parametrize("web_root", [
    "/var/spool/cron/crontabs",
    "/var/spool/cron",
    "/var/lib/site",
    "/var/log/site",
    "/var/cache/site",
    "/home/bob",
    "/home/bob/public_html",
])
def test_a_system_place_or_another_home_is_refused(ca_pem, web_root):
    with pytest.raises(HostSetupError):
        host_setup_script(_entry(ca_pem), "p", web_root=web_root)


@pytest.mark.parametrize("web_root", ["/var/www/site", "/srv/site", f"/home/{USER}/site"])
def test_a_web_root_still_goes(ca_pem, web_root):
    script = host_setup_script(_entry(ca_pem), "p", web_root=web_root)

    call = _call(script, "sezam_web_root")
    assert call == f"sezam_web_root {web_root} {USER}"
    assert script.index(call) < script.index("chgrp -R")


def test_the_match_block_closes_key_lookups_and_forwarding_and_is_checked(ca_pem):
    script = host_setup_script(_entry(ca_pem), "p")
    block = script[script.index(f"Match User {USER}"):]
    block = block[:block.index("SEZAM_EOF")]

    assert "    AuthorizedKeysCommand none\n" in block
    assert "    DisableForwarding yes\n" in block
    call = _call(script, "sezam_sshd_effective")
    for want in ("'authorizedkeysfile none'", "'authorizedkeyscommand none'",
                 "'disableforwarding yes'", "'passwordauthentication no'",
                 f"'trustedusercakeys /etc/ssh/sezam_ai_ca_{USER}.pub'"):
        assert want in call
    assert script.index("sshd -t") < script.index(call) < script.index("systemctl reload ssh")


needs_sh = pytest.mark.skipif(not (SH or _wsl_sh()), reason="needs a POSIX sh with GNU stat (or WSL)")


@needs_sh
def test_the_host_refuses_what_sshd_does_not_apply(ca_pem):
    script = host_setup_script(_entry(ca_pem), "p")
    function, call = _function(script, "sezam_sshd_effective"), _call(script, "sezam_sshd_effective")
    applied = " ".join(call.split(" ")[2:])  # the wanted lines, as sshd -T prints them
    stub = f"sshd() {{ for l in {applied}; do printf '%s\\n' \"$l\"; done; }}\n"

    ok = _run(function, stub + call)
    assert ok.returncode == 0, ok.stdout + ok.stderr

    # An earlier 'Match all' in sshd_config.d kept passwords on.
    earlier = stub.replace("'passwordauthentication no'", "'passwordauthentication yes'")
    refused = _run(function, earlier + call)
    assert refused.returncode != 0
    assert "passwordauthentication no" in refused.stderr


@needs_sh
def test_the_host_refuses_a_web_root_that_is_a_home_or_links_to_a_system_place(ca_pem):
    function = _function(host_setup_script(_entry(ca_pem), "p", web_root="/var/www/site"), "sezam_web_root")
    accounts = (
        'd=$(mktemp -d); mkdir -p "$d/site/bob" "$d/carol" "$d/www"\n'
        "getent() { printf '%s\\n' "
        '"root:x:0:0::/root:/bin/bash" "bob:x:1001:1001::$d/site/bob:/bin/bash" '
        f'"carol:x:1002:1002::$d/carol:/bin/sh" "www-data:x:33:33::$d/www:/usr/sbin/nologin" '
        f'"{USER}:x:1003:1003::$d/site:/bin/bash"; }}\n'
    )

    holds = _run(function, accounts + f'sezam_web_root "$d/site" {USER}')
    assert holds.returncode != 0 and "holds the home of bob" in holds.stderr

    inside = _run(function, accounts + f'mkdir "$d/carol/pub"; sezam_web_root "$d/carol/pub" {USER}')
    assert inside.returncode != 0 and "in the home of carol" in inside.stderr

    linked = _run(function, accounts + f'ln -s /etc "$d/www/etc"; sezam_web_root "$d/www/etc" {USER}')
    assert linked.returncode != 0 and "system directory" in linked.stderr

    # A home without a login shell (www-data) and the AI's own home pass.
    fine = _run(function, accounts + f'mkdir "$d/www/site"; sezam_web_root "$d/www/site" {USER}')
    assert fine.returncode == 0, fine.stdout + fine.stderr
