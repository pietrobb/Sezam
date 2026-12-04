"""R18-M3 (review f474fc4): the CLI said nothing of why the admin of an old
organisation waits for the team log.

An organisation an older server made (members, no team log) upgraded its
server. Next to the other accounts the server takes nobody as the admin
without a log, so it refuses the admin's new folder (team_log_required). The
push showed only conflicts ('admin only', 'run pull, then conflicts') and
'sezam status' an unsent change; neither named 'sezam team-log init', the one
way out.
"""

from __future__ import annotations

from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    PASSWORD,
    _client,
    _vault,
    server,
)


def test_the_admin_of_an_old_organisation_is_told_to_found_the_log(server, tmp_path, monkeypatch):  # noqa: F811
    from sezam import cli
    from sezam.vault import pending_states
    from sezam.vault.revocation import push_report

    from tests.legacy_org import allow_members_without_log
    from tests.test_revoke_unseen_grant_sm23 import invite_bob

    url, _db = server
    admin = _vault(tmp_path / "admin", "admin")
    cli._server_connect_flow(url, admin, PASSWORD)
    client = _client(admin, url)
    allow_members_without_log(monkeypatch)  # an organisation of an older server
    invite_bob(url, client, tmp_path, monkeypatch)
    monkeypatch.undo()  # the server is upgraded
    assert client.team_state() is None

    admin.create_node("Ops")
    result = client.push()
    assert result["conflicts"] and all(c["code"] == "team_log_required" for c in result["conflicts"])
    report = " ".join(line for _, line in push_report(admin, result))
    assert "sezam team-log init" in report, report
    states = {s.key: s for s in pending_states.pending_states(admin)}
    assert "sezam team-log init" in states["writes_refused"].resolve, states["writes_refused"]
    admin.lock()
