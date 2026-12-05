"""Review 11 R11-P2-1a: whom a device trusts the team log through is the core's.

The desktop (team_log_state.founder_key_lineage/log_trusted), the page
(app.js webFounderLineage/webTeamLogTrusted) and the phone
(team_log_client.dart teamFounderLineage/localTeamLogTrusted, the genesis
read with a raw jsonDecode) each walked the log for the founder's keys and
judged trust on their own. One copy now: core/src/trust.rs, on the shared
vectors tests/vectors/team_log_trust.json (tests/team_log_trust_vectors.py).
Each client is run on the vectors and must answer as the core does, through
the core.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

from sezam.vault import sync_core, team_log_state
from sezam.vault.sync_common import CONFIRMED_MEMBER_KEYS_META
from tests.team_log_trust_vectors import VECTORS_PATH, build_vectors, dump
from tests.test_cross_client_password_change import _phone
from tests.test_review_web import _function, _run_source

VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
PHONE_TEST = "test/r11_team_log_trust_test.dart"


def _case_input(case: dict) -> dict:
    return {k: v for k, v in case.items() if k not in ("name", "expect")}


def test_the_builder_still_produces_the_stored_vectors():
    assert dump(build_vectors()) == VECTORS_PATH.read_text(encoding="utf-8")


def test_the_core_answers_every_vector():
    assert len(VECTORS["lineage"]) == 8 and len(VECTORS["trusted"]) > 100
    for case in VECTORS["lineage"]:
        assert sync_core.call("team_log_founder_lineage", bodies=case["bodies"]) == case["expect"], case["name"]
    for case in VECTORS["trusted"]:
        assert sync_core.call("team_log_trusted", **_case_input(case)) is case["expect"], case["name"]


class _Db:
    def __init__(self, case: dict):
        self.case = case

    def fetchall(self, sql, *args):
        assert "FROM team_log ORDER BY seq" in sql
        return [{"body": b} for b in self.case["bodies"]]

    def get_meta(self, name):
        assert name == team_log_state.CONFIRMED_GENESIS_META
        return self.case.get("confirmed_genesis")

    def get_meta_json(self, name):
        assert name == CONFIRMED_MEMBER_KEYS_META
        return self.case.get("confirmed_member_keys")


def test_the_desktop_asks_the_core(monkeypatch):
    asked = []
    real = sync_core.call
    monkeypatch.setattr(sync_core, "call", lambda op, **kw: asked.append(op) or real(op, **kw))
    for case in VECTORS["lineage"]:
        founder, keys = team_log_state.founder_key_lineage(_Db(case))
        assert (founder, keys) == (case["expect"]["founder_id"], {tuple(k) for k in case["expect"]["keys"]})
    # The desktop always holds its keys, and a refused log has no state.
    checked = 0
    for case in VECTORS["trusted"]:
        if case["refused"] or case["signing_pk"] is None:
            continue
        keypair = SimpleNamespace(signing_pk=bytes.fromhex(case["signing_pk"]),
                                  encryption_pk=bytes.fromhex(case["encryption_pk"]))
        state = SimpleNamespace(genesis_hash=case["genesis_hash"])
        got = team_log_state.log_trusted(_Db(case), case["user_id"], keypair, state)
        assert got is case["expect"], case["name"]
        checked += 1
    assert checked > 100
    assert "team_log_founder_lineage" in asked and "team_log_trusted" in asked


def test_the_page_asks_the_core():
    helpers = "\n".join(_function(n) for n in ("webTeamLogTrusted", "webFounderLineage", "hexToBytes"))
    script = """(() => {
      const V = %s;
      const asked = [];
      const call = SezamSyncCore.call;
      SezamSyncCore.call = (op, args) => { asked.push(op); return call(op, args); };
      const log = c => ({ records: c.bodies.map(body => ({ body })), team: { genesisHash: c.genesis_hash } });
      const lineage = V.lineage.map(c => {
        const { founderId, known } = webFounderLineage(log(c));
        return [c.name, { founder_id: founderId, keys: known }];
      });
      // The page holds no confirmed member fingerprints.
      const trusted = V.trusted.filter(c => !Object.keys(c.confirmed_member_keys).length).map(c => {
        state.confirmedTeamGenesis = c.confirmed_genesis;
        state.userId = c.user_id;
        state.keypair = c.signing_pk === null ? null
          : { signingPk: hexToBytes(c.signing_pk), encryptionSk: new Uint8Array(32) };
        const sodium = { crypto_scalarmult_base: () => hexToBytes(c.encryption_pk) };
        return [c.name, webTeamLogTrusted(sodium, log(c), c.refused ? new Error('refused') : null)];
      });
      return { lineage, trusted, asked: [...new Set(asked)] };
    })()""" % json.dumps({"lineage": VECTORS["lineage"], "trusted": VECTORS["trusted"]})
    out = _run_source(helpers, script)
    expect = {c["name"]: c["expect"] for c in VECTORS["lineage"] + VECTORS["trusted"]}
    for name, got in out["lineage"] + out["trusted"]:
        assert got == expect[name], name
    assert len(out["trusted"]) > 50
    assert sorted(out["asked"]) == ["team_log_founder_lineage", "team_log_trusted"]


def test_the_phone_asks_the_core(tmp_path):
    source = (VECTORS_PATH.parents[2] / "mobile" / "lib" / "services" / "team_log_client.dart").read_text(
        encoding="utf-8")
    start = source.index("bool localTeamLogTrusted(")
    copy = source[start:source.index("Map<String, Object?>? teamLogPin(", start)]
    assert "syncCore('team_log_trusted'" in copy and "syncCore('team_log_founder_lineage'" in copy
    assert "jsonDecode" not in copy and "member.keys" not in copy
    out = _phone("http://127.0.0.1:9", tmp_path, {}, {}, PHONE_TEST)
    assert "All tests passed!" in out, out
