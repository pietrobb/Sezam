"""R13 lost grant D, half 4 (removal-unnamed review 3, N1): the lost part of
the server's log readmitted Dave (member.remove and member.add in one append)
and a device that knows only the log put back removed him, or let him in. The
core takes a lost readmit whole or not at all, so on ce3b0de the laptop and
the devices of every member who had seen it refused the log for good: "it
holds one half of the readmit", 'team-log follow-server' and the full resync
too. What was done anew on the server's log decides now.
"""

from __future__ import annotations

import copy

import pytest

from sezam import teamlog
from sezam.vault import revocation
from sezam.vault.team_migration import add_member
from tests import lost_grant as lg
from tests.test_integration_client_server import _client, server  # noqa: F401
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_grant_key import _team
from tests.test_r13_removal_unnamed import (  # noqa: F401
    Desktop, _dave_in_log, _dave_opens, _nothing_waits, _reads, _secret, holder,
)
from tests.test_r13_rotation_meets_a_key_the_log_lost import _forget_server_cache, _lose_the_log

JOINED_OR_NAMED = pytest.mark.parametrize("grant", ["joined", "raised"], ids=["not named", "named"])


def _readmit(run, name="dave", level="write", *between) -> None:
    """As 'sezam team-log readmit': remove and add in one append, the re-key, the grant again."""
    client = _client(run.laptop, run.url)
    user_id = run.ids[name]
    member = client.team_state().members[user_id]
    client.append_team_log([*between[:1], ("member.remove", {"user_id": user_id}), ("member.add", {
        "user_id": user_id, "signing_pk": member.signing_pk, "encryption_pk": member.encryption_pk,
        "role": "member"}), *between[1:]])
    client.pin_envelope_holder_keys(exclude=(user_id,))
    if run.laptop.rekey_after_revocation(user_id) > 0:
        client.push()
    if level:
        lg._give(run, name, run.folder, level)
    for vault in (run.vaults[name], run.vaults["bob"], run.laptop):
        _sync(vault, run.url)


def _lost_readmit(server, tmp_path, monkeypatch, holder, who, grant="raised", before=_readmit):  # noqa: F811
    def before_loss(run):
        before(run)
        holder(run, who)
        run.holder.pull()

    return lg.set_up(server, tmp_path, monkeypatch, grant=grant, before_loss=before_loss)


def _its_own_change(run) -> None:
    """A record of the second desktop's, so that its log forks here."""
    revocation.grant_member(run.short, _client(run.short, run.url), run.ids["bob"], run.ops, "write",
                            confirm_fingerprint=lambda _fp: True)


@JOINED_OR_NAMED
@pytest.mark.parametrize("who", ["admin", "bob"])
def test_a_removal_after_a_lost_readmit_is_followed(server, tmp_path, monkeypatch, holder, who, grant):  # noqa: F811
    run = _lost_readmit(server, tmp_path, monkeypatch, holder, who, grant)
    dave = run.vaults["dave"]
    lg.remove(run, "short desktop", "dave")
    first = _secret(run, run.short, "first")
    run.holder.pull()
    if type(run.holder) is Desktop:
        assert _reads(run.holder.vault, first) == "first"
    assert lg.settle(run) == []
    run.holder.pull()
    _nothing_waits(run, run.laptop, run.short)
    assert _dave_in_log(run) is False
    for vault, name in ((run.laptop, "second"), (run.short, "third")):
        item = _secret(run, vault, name)
        assert not _dave_opens(run, dave, item)
        _sync(run.vaults["bob"], run.url)
        assert _reads(run.vaults["bob"], item) == name


def test_the_lost_readmit_served_again_lets_nobody_in(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """The device withdrew both halves with what it left behind: a server that
    serves its old log up to them, in place of the removal, is not followed."""
    run = _team(server, tmp_path, monkeypatch, "write")
    _readmit(run)
    lost = copy.deepcopy(sorted(run.db._storage["team_log"], key=lambda r: r["seq"]))
    holder(run)
    _lose_the_log(run.db)
    _sync(run.short, run.url)
    kept = len(run.db._storage["team_log"])
    assert [teamlog.parse_body(r["body"])["type"] for r in lost[kept:kept + 2]] == ["member.remove", "member.add"]
    _its_own_change(run)
    lg.remove(run, "short desktop", "dave")
    run.holder.pull()
    assert _dave_in_log(run) is False
    run.db._storage["team_log"] = lost[:kept + 2]
    _forget_server_cache()
    with pytest.raises(RuntimeError, match="is one this device withdrew"):
        run.holder.pull()


@JOINED_OR_NAMED
@pytest.mark.parametrize("who", ["admin", "bob"])
def test_a_full_resync_takes_it_too(server, tmp_path, monkeypatch, who, grant):  # noqa: F811
    run = lg.set_up(server, tmp_path, monkeypatch, grant=grant, before_loss=_readmit)
    lg.remove(run, "short desktop", "dave")
    vault = run.laptop if who == "admin" else run.vaults[who]
    _client(vault, run.url).full_resync(confirmed=True)
    assert lg.settle(run) == [] and _dave_in_log(run) is False


def test_let_in_there_as_well_he_keeps_what_the_readmit_left_him(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """The second desktop, whose log never named him, lets him in on the same
    keys. His access in Ops is from before the readmit, which took it."""
    def before(run):
        lg._give(run, "dave", run.ops, "write")
        _readmit(run)

    run = _lost_readmit(server, tmp_path, monkeypatch, holder, "admin", "joined", before)
    _its_own_change(run)
    add_member(run.short, _client(run.short, run.url), run.ids["dave"], lambda _fp: True)
    run.holder.pull()
    assert _state(run.db).access[run.folder].get(run.ids["dave"]) == "write"  # made again by this device
    assert lg.settle(run) == []
    team = _state(run.db)
    assert _dave_in_log(run) is True
    assert team.access[run.folder][run.ids["dave"]] == "write"
    assert run.ids["dave"] not in team.access[run.ops]
    _nothing_waits(run, run.laptop)


def test_a_removal_made_after_the_lost_readmit_is_made_again(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """The laptop readmitted Dave and then removed him for good; the second
    desktop let him in on the log put back: the laptop's removal decides."""
    def before(run):
        _readmit(run)
        revocation.revoke_member(run.laptop, _client(run.laptop, run.url), run.ids["dave"])

    run = _lost_readmit(server, tmp_path, monkeypatch, holder, "admin", "joined", before)
    next(u for u in run.db._storage["users"] if u["id"] == run.ids["dave"])["status"] = "active"
    _its_own_change(run)
    add_member(run.short, _client(run.short, run.url), run.ids["dave"], lambda _fp: True)
    run.holder.pull()
    assert _dave_in_log(run) is False


def test_one_lost_readmit_inside_anothers(server, tmp_path, monkeypatch, holder):  # noqa: F811
    """Carol's removal and readmission lie around Dave's: with his gone, hers
    is a readmit too, and the server's log holds one half of each."""
    def before(run):
        carol = _client(run.laptop, run.url).team_state().members[run.ids["carol"]]
        _readmit(run, "dave", "write", ("member.remove", {"user_id": run.ids["carol"]}), ("member.add", {
            "user_id": run.ids["carol"], "signing_pk": carol.signing_pk, "encryption_pk": carol.encryption_pk,
            "role": "member"}))

    run = _lost_readmit(server, tmp_path, monkeypatch, holder, "bob", "raised", before)
    for name in ("dave", "carol"):
        lg.remove(run, "short desktop", name)
    run.holder.pull()
    assert lg.settle(run) == []
    assert not any(_state(run.db).members[run.ids[name]].active for name in ("dave", "carol"))


@pytest.mark.parametrize("who", ["admin", "bob"])
def test_a_removal_that_is_the_lost_readmits_first_half_stands(server, tmp_path, monkeypatch, holder, who):  # noqa: F811
    """The lost readmit starts right where the log put back ends: the second
    desktop's member.remove is the lost one byte for byte, and the fork lies
    between the two halves. He stays out, and the next re-key gives him nothing."""
    run = _team(server, tmp_path, monkeypatch, "write")
    dave = run.vaults["dave"]
    _readmit(run)
    lost = {r["seq"]: r["sig"] for r in run.db._storage["team_log"]}
    holder(run, who)
    _lose_the_log(run.db)
    _sync(run.short, run.url)
    kept = len(run.db._storage["team_log"])
    lg.remove(run, "short desktop", "dave")
    assert run.db._storage["team_log"][kept]["sig"] == lost[kept]
    for _ in range(2):
        run.holder.pull()
    assert lg.settle(run) == [] and _dave_in_log(run) is False
    lg.remove(run, "short desktop", "carol")
    assert lg.settle(run) == []
    run.holder.pull()
    item = _secret(run, run.short, "second")
    assert not _dave_opens(run, dave, item)
    for vault in (run.laptop, run.vaults["bob"], lg.fresh_device(run, "bob-new", "bob")):
        _sync(vault, run.url)
        assert _reads(vault, item) == "second"
    _nothing_waits(run, run.laptop, run.short)


@pytest.mark.parametrize("who", ["admin", "bob"])
def test_a_lost_readmit_with_nothing_after_it(server, tmp_path, monkeypatch, holder, who):  # noqa: F811
    """Dave held no folder: the two halves are all the server lost."""
    run = _team(server, tmp_path, monkeypatch)
    add_member(run.laptop, _client(run.laptop, run.url), run.ids["dave"], lambda _fp: True)
    _sync(run.short, run.url)
    _readmit(run, level=None)
    holder(run, who)
    _lose_the_log(run.db)
    _sync(run.short, run.url)
    _its_own_change(run)
    lg.remove(run, "short desktop", "dave")
    run.holder.pull()
    assert lg.settle(run) == [] and _dave_in_log(run) is False
    run.holder.pull()
