from sezam import cli
from tests.test_integration_client_server import server, _vault, _client, PASSWORD  # noqa

def test_prejoin(server, tmp_path):
    url, db = server
    cli._poll_for_approval = lambda *a, **k: None
    adm = _vault(tmp_path / "admin", "admin")
    cli._server_connect_flow(url, adm, PASSWORD)
    ca = _client(adm, url)
    inv = ca.create_invitation()
    carol = _vault(tmp_path / "carol", "carol")
    f = carol.create_node("BeforeJoin")
    carol.create_entry(f, "bank", [{"key": "password", "value": "pre-join", "sensitive": True}])
    cli._server_register_and_upload(url, carol, PASSWORD, is_bootstrap=False,
        invitation_token=inv["invitation_token"], genesis_hash=inv.get("genesis_hash"))
    ca.approve_user(carol.db.get_meta("user_id"))
    cc = _client(carol, url)
    for i in range(3):
        cc.pull(); r = cc.push()
        print("carol push", len(r.get("accepted", [])), [(c["id"][-4:], c.get("error")) for c in r.get("conflicts", [])])
