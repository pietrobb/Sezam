"""A week of ordinary team life, and nothing is ever lost on the server.

The guard for every deletion of code that exists "only for a loss" or "only for
an old database" (docs/SIMPLIFICATION.md, step 4; packages L1 and X): if a
deleted line also served one of the plain things a team does, somebody here no
longer sees what he should, is told something, or has something waiting.

Anna is the admin and has a laptop and the page. Boris joins on his phone and
has a laptop too. Cyril has a laptop and is away from Tuesday to Friday. Dana has
only the page and leaves the team on Wednesday.
"""

from __future__ import annotations

import os
from collections import Counter
from contextlib import closing

from sezam import cli
from sezam.vault import pending_states, revocation
from sezam.vault.team_migration import hand_over_admin
from tests.key_changes import change_keys
from tests.phone_device import flutter
from tests.test_integration_client_server import (  # noqa: F401  (fixture)
    NEW_PASSWORD,
    PASSWORD,
    _client,
    _logged_member,
    _share_with_logged_member,
    _vault,
    server,
)
from tests.test_r13_phone_member_shared_folder import MEMBER_PASSWORD, _approve
from tests.test_review_web import pytestmark  # noqa: F401
from tests.three_programs import Desktop, Page, Phone

BORIS_NEW = "Boris-has-a-new-one-2026!"


def together(*people) -> None:
    """Each syncs once. Nobody is told anything."""
    for person in people:
        said = person.sync()
        assert said is None, (type(person).__name__, said)


def see(expected: dict, *people) -> None:
    """All show exactly this after one sync each, or a second one for who was
    before somebody with something to send."""
    wanted = set(expected.items())
    together(*people)
    together(*(person for person in people if person.shown() != wanted))
    for person in people:
        assert person.shown() == wanted, type(person).__name__


def waiting(person: Desktop) -> list[str]:
    """What 'sezam status' lists, less its advice to an admin who is alone."""
    return [state.summary for state in pending_states.pending_states(person.vault)
            if state.key != "lone_admin_without_recovery"]


def test_an_ordinary_week(server, tmp_path, monkeypatch, caplog):  # noqa: F811
    url, db = server
    # Without flutter his phone is a laptop, so that the week runs everywhere.
    has_a_phone = flutter() is not None or os.environ.get("SEZAM_REQUIRE_FLUTTER") == "1"
    monkeypatch.setattr(cli, "_poll_for_approval", lambda *a, **k: None)
    with closing(Desktop(url, tmp_path / "anna", "anna")) as anna:
        ops = anna.vault.create_node("Ops")
        anna.write("vpn", "v1", ops)
        anna.sign_in()

        def invite(name: str) -> dict:
            made = _client(anna.vault, url).create_invitation()
            return {"token": made["invitation_token"], "genesis": made["genesis_hash"]}

        def on_a_desktop(name: str) -> Desktop:
            paper = invite(name)
            person = Desktop(url, tmp_path / name, name)
            cli._server_register_and_upload(url, person.vault, PASSWORD, is_bootstrap=False,
                                            invitation_token=paper["token"], genesis_hash=paper["genesis"])
            ids[name] = _approve(db, anna.vault, url, name)
            return person

        ids: dict[str, str] = {}

        # ── Monday: three people join, each their own way, and share Ops.
        if has_a_phone:
            boris = Phone(url, tmp_path / "boris-phone", "boris")
        else:
            boris = on_a_desktop("boris")
        with closing(boris), closing(on_a_desktop("cyril")) as cyril, \
                closing(Page(url, tmp_path / "dana", "dana")) as dana:
            if has_a_phone:
                paper = invite("boris")
                assert boris.do("register", username="boris", password=PASSWORD,
                                invitation=f"{url}/?invite={paper['token']}#g={paper['genesis']}") is None, boris.last
                ids["boris"] = _approve(db, anna.vault, url, "boris")
                assert boris.do("approved", username="boris", password=PASSWORD) is None, boris.last
            paper = invite("dana")
            joined = dana.tab.register(
                lambda: ids.update(dana=_approve(db, anna.vault, url, "dana")), username="dana",
                password=MEMBER_PASSWORD, invitation=paper["token"], genesis=paper["genesis"])
            assert joined["error"] is None, joined
            for name in ("boris", "cyril", "dana"):
                _share_with_logged_member(url, anna.vault, ids[name], ops, "write")
            everything = {"vpn": "v1"}
            see(everything, anna, boris, cyril, dana)
            boris.write("wifi", "w1", ops)
            cyril.write("router", "r1", ops)
            dana.write("printer", "p1", ops, send=True)
            everything |= {"wifi": "w1", "router": "r1", "printer": "p1"}
            see(everything, anna, boris, cyril, dana)

            # ── Tuesday: the network drops answers. Nothing is there twice.
            boris.write("switch", "s1", ops)
            boris.sync_with_a_lost_answer()
            anna.write("nas", "n1", ops)
            anna.sync_with_a_lost_answer()
            dana.write_with_a_lost_answer("scanner", "c1", ops)
            everything |= {"switch": "s1", "nas": "n1", "scanner": "c1"}
            see(everything, anna, boris, cyril, dana)
            held = Counter(row["object_type"] for row in db._storage["vault_objects"] if not row["is_deleted"])
            assert held["entry"] == len(everything)
            # Cyril writes one more item on the train, and is away.
            cyril.write("draft", "d1", ops)

            # ── Wednesday: Anna removes Dana, on the page; what is written next is not for Dana.
            with closing(Page(url, tmp_path / "anna-page", "anna")) as annas_page:
                annas_page.sign_in()
                annas_page.edit("vpn", "v2", send=True)
                everything |= {"vpn": "v2"}
                assert annas_page.do("revoke", user_id=ids["dana"], confirm=True) is None, annas_page.last
                see(everything, annas_page, anna, boris)
                anna.write("safe", "after Dana", ops)
                everything |= {"safe": "after Dana"}
                see(everything, anna, annas_page, boris)
                assert dana.sync() is not None, "the page of a removed member goes on"
                assert ("safe", "after Dana") not in dana.shown()
                dana.new_tab()
                assert dana.do("login", username="dana", password=MEMBER_PASSWORD) is not None

                # ── Thursday: new passwords, and each device has something unsent.
                with closing(Desktop(url, tmp_path / "boris-laptop", "boris")) as second:
                    second.sign_in()
                    boris.write("hub", "h1", ops)
                    second.write("camera", "m1", ops)
                    change_keys(second.vault, PASSWORD, BORIS_NEW)
                    second.password = BORIS_NEW
                    boris.password_changed(BORIS_NEW)
                    change_keys(anna.vault, PASSWORD, NEW_PASSWORD)
                    anna.password = NEW_PASSWORD
                    annas_page.new_tab()
                    annas_page.sign_in(NEW_PASSWORD)
                    everything |= {"hub": "h1", "camera": "m1"}
                    see(everything, second, boris, anna, annas_page)
                    boris.edit("camera", "m2")
                    everything |= {"camera": "m2"}
                    see(everything, boris, second, anna, annas_page)

                    # ── Friday: Cyril is back. He missed a removal, a new folder key and two passwords.
                    everything |= {"draft": "d1"}
                    see(everything, cyril, anna, annas_page, boris, second)
                    anna.vault.delete_entry(anna.find("vpn"))
                    del everything["vpn"]
                    see(everything, anna, annas_page, boris, second, cyril)

                    # ── The weekend: all is quiet, everything opens, and a new device sees the same.
                    for person in (anna, second, cyril):
                        assert waiting(person) == []
                        assert person.opened_without_the_server() == set(everything.items())
                    for name, password in (("anna", NEW_PASSWORD), ("boris", BORIS_NEW), ("cyril", PASSWORD)):
                        with closing(Desktop(url, tmp_path / f"new-{name}", name)) as new:
                            new.sign_in(password)
                            see(everything, new)
                            assert waiting(new) == []
                    if has_a_phone:
                        assert boris.opened_without_the_server() == set(everything.items())
    for word in ("rollback", "went back", "TeamLogMismatch"):
        assert word not in caplog.text


def test_the_admin_role_goes_to_a_colleague_for_a_week_and_comes_back(server, tmp_path):  # noqa: F811
    """Anna is on holiday. Boris is the admin meanwhile: he removes Dana, which
    gives Ops a new key, and makes a folder; his other laptop was away."""
    url, _db = server
    with closing(Desktop(url, tmp_path / "anna", "anna")) as anna:
        ops = anna.vault.create_node("Ops")
        anna.write("vpn", "v1", ops)
        anna.sign_in()
        ids, people = {}, {}
        for name in ("boris", "cyril", "dana"):
            ids[name], vault = _logged_member(url, tmp_path, anna.vault, name, keep=True)
            people[name] = Desktop(url, tmp_path / name, name, vault)
            _share_with_logged_member(url, anna.vault, ids[name], ops, "write")
        boris, cyril, dana = people.values()
        with closing(boris), closing(cyril), closing(dana), \
                closing(Desktop(url, tmp_path / "boris-other", "boris")) as other:
            other.sign_in()
            everything = {"vpn": "v1"}
            see(everything, anna, boris, cyril, dana, other)
            other.write("on the train", "t1", ops)

            hand_over_admin(anna.vault, _client(anna.vault, url), ids["boris"], lambda _fingerprint: True)
            together(boris, anna)
            revocation.revoke_member(boris.vault, _client(boris.vault, url), ids["dana"])
            assert boris.sync() is None
            boris.write("safe", "after Dana", ops)
            projects = boris.vault.create_node("Projects")
            boris.write("plan", "p1", projects)
            assert boris.sync() is None
            _share_with_logged_member(url, boris.vault, ids["cyril"], projects, "write")
            everything |= {"on the train": "t1", "safe": "after Dana", "plan": "p1"}
            see(everything, boris, cyril, other)
            assert dana.sync() is not None and "safe" not in dict(dana.shown())

            hand_over_admin(boris.vault, _client(boris.vault, url), anna.vault.db.get_meta("user_id"), lambda _fp: True)
            assert anna.sync() is None
            # What an admin made is his by the role alone: now it has to be shared with him.
            _share_with_logged_member(url, anna.vault, ids["boris"], projects, "write")
            see(everything, anna, boris, other, cyril)
            cyril.write("later", "l1", ops)
            boris.write("plan 2", "p2", projects)
            anna.write("back", "b1", ops)
            everything |= {"later": "l1", "plan 2": "p2", "back": "b1"}
            see(everything, cyril, boris, other, anna)
            for person in (anna, boris, other, cyril):
                assert waiting(person) == []
