"""Does the program follow the rules? Every story of the model, told to the real desktop and the real server (telling.py).

    python -m pytest -q tests/model/replay.py               # all; the CI job `rules` runs it
    python tests/model/replay.py tell "forgotten password"  # the stories with these words in their name: each telling, in words
    python tests/model/replay.py write                      # after a package: takes off the list "not yet" what passes now

The stories: stories.json has the shortest one of every mistake and every other rule the model was given (stories.py); they are
told under the right rules. daily.json has those of an ordinary day. Each is told plainly, and again with each request lost and
with each reply lost, as far as the program can go with it.

not_yet.json lists what the program cannot do yet, per package of the simplification that brings it: the stories, each with the
step and the thing at which the pictures first differ; and the cuts, by the kind of step in which the line broke and the thing
that differs then, until the device synchronises again. What differs "for good" after a cut is listed with its story and step.
"later" means that the program works another way until that package; "defect" that a person can meet it today. The list only
becomes shorter: what is not on it is red, what is on it and passes is red, and LISTED never goes up.
"""
from __future__ import annotations

import functools
import json
import logging
import re
import sys
from pathlib import Path
from typing import NamedTuple

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT)] if str(ROOT) not in sys.path else []

from sezam.crypto.aead import encrypt_dek_wrap  # noqa: E402
from sezam.models import ulid_to_bytes  # noqa: E402
from sezam.vault import pending_states, revocation  # noqa: E402
from sezam.vault.crud import Vault  # noqa: E402
from sezam.vault.dek import DEKManager  # noqa: E402
from sezam.vault.sync_client import SyncClient  # noqa: E402
from tests.model import program as P  # noqa: E402
from tests.model.telling import WORLDS, Difference, Telling, alike  # noqa: E402

HERE = Path(__file__).resolve().parent
STORIES = {s["name"]: s for f in ("stories.json", "daily.json") for s in json.loads((HERE / f).read_text(encoding="utf-8"))}
NOT_YET = HERE / "not_yet.json"
pytestmark = pytest.mark.usefixtures("real_clock")  # the real server's own time
LISTED = 62                  # stories and kinds of cuts on the list "not yet": never raise it


def groups() -> list[dict]:
    return json.loads(NOT_YET.read_text(encoding="utf-8"))


def stories_listed() -> dict[str, str]:
    return {story: where for g in groups() for story, where in g["stories"].items()}


def cuts_listed() -> set[tuple[str, str]]:
    return {(kind, what) for g in groups() for kind, whats in g["cuts"].items() for what in whats}


def where(d: Difference) -> str:
    return f"step {d.step}: {d.what}"


def kind_of_cut(story: dict, label, what: str) -> tuple[str, str]:
    """("remove", "the device waits for"): the step in which the line broke, and what differs, without names."""
    world = WORLDS[story["world"]]
    for general, names in (("the device", world.devices), ("the item", world.items), ("a person", [(name,) for name in P.NAMES])):
        for name, *_ in names:
            what = what.replace(name, general)
    return label[0], what


@functools.cache
def server() -> P.Server:
    return P.Server()


class Told(NamedTuple):
    first: Difference | None    # of the plain telling
    cuts: list                  # what differs after a cut: (how it was cut, its kind, the difference)
    left_out: list              # the steps that neither the rules nor the program offer

    def nothing(self, name) -> bool:
        return len(self.left_out) == len(STORIES[name]["steps"])


@functools.cache
def tell(name: str) -> Told:
    """After the first difference of the plain telling there is nothing to cut; a cut that ends like it is not counted again."""
    story, cuts = STORIES[name], []
    plain = Telling(server(), story)
    first = plain.tell()
    lines = [(step, k, what) for step, requests in plain.requests.items() if not first or step < first.step
             for k in range(1, requests + 1) for what in ("request", "reply")]
    for step, k, what in lines:
        cut = Telling(server(), story, (step, k, what), first)
        last = cut.tell()
        found = [(kind_of_cut(story, plain.labels[step], d.what), d) for d in cut.waited]
        if last and not alike(last, first):         # listed one by one: "the device says" would excuse every lock-out
            found.append(((plain.labels[step][0], f"for good: {name}, {where(last)}"), last))
        cuts += [(f"step {step}, {what} {k} lost", kind, d) for kind, d in found]
    return Told(first, cuts, plain.left_out)


@pytest.mark.parametrize("name", STORIES)
def test_the_program_follows_the_rules(name):
    first, cuts, _left_out = tell(name)
    listed, known = stories_listed().get(name), cuts_listed()
    assert not first or listed, f"the program leaves the rules in step {first.step}: {first.sentence} {first.words()}"
    assert first or not listed, "take this story off the list not_yet.json: it passes now"
    assert not first or listed == where(first), f"it differs at another place now: {where(first)} (replay.py write)"
    new = [f"{how}, step {d.step}: {d.sentence} {'for good: ' * kind[1].startswith('for good: ')}{d.words()}"
           for how, kind, d in cuts if kind not in known]
    assert not new, "the program leaves the rules when the line breaks:\n" + "\n".join(new)


def test_the_list_only_becomes_shorter():
    met = {kind for name in STORIES for _how, kind, _d in tell(name).cuts}
    assert cuts_listed() <= met, f"no cut ends like this now. Unless a story is red too, it passes; replay.py write: {cuts_listed() - met}"
    entries = [story for g in groups() for story in g["stories"]]
    entries += [(kind, what) for g in groups() for kind, whats in g["cuts"].items() for what in whats]
    assert len(entries) == len(set(entries)) == LISTED, "what passes leaves the list, and LISTED goes down with it"
    assert set(stories_listed()) <= set(STORIES)
    assert all(g["package"] and g["why"] and g["kind"] in ("later", "defect") for g in groups())


def test_a_story_that_passes_has_to_leave_the_list(monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], "stories_listed", lambda: {"share a folder": "step 1: something"})
    with pytest.raises(AssertionError, match="take this story off the list"):
        test_the_program_follows_the_rules("share a folder")


def test_every_mistake_and_every_other_rule_has_its_story():
    import stories
    told = [(s["world"], s["rules"]) for s in STORIES.values() if "rules" in s]
    assert [r for r in stories.runs() if (r[0], r[1]) not in told] == []


def _no_new_key(vault, client, user_id):
    return 0


def _theirs_instead(client, object_id, keep):
    return RESOLVE(client, object_id, "server")


def _not_while_an_edit_waits(program, d, q):
    if not program.vaults[d].db.fetchone("SELECT 1 FROM outbox WHERE kind = 'write'"):
        REMOVE(program, d, q)


def _archived_the_wrong_way(keys, old, node_id, removed_user_id=None):
    old_key = bytes(keys.unlock_dek(old))
    new, new_key = REKEY(keys, old, node_id, removed_user_id)
    archive = keys._db.fetchone("SELECT id FROM dek_archive WHERE replaced_by = ?", (new,))["id"]
    keys._db.execute("UPDATE dek_archive SET encrypted_dek = ? WHERE id = ?", (
        encrypt_dek_wrap(new_key, old_key, ulid_to_bytes(old), ulid_to_bytes(archive)), archive))
    return new, new_key


def _forgotten(vault, user_id, exc):
    pending_states.clear_rekey_batch(vault.db)
    vault.db.execute("DELETE FROM outbox")
    return RuntimeError(str(exc))


def _thrown_away(client):
    try:
        return PUSH(client)
    except RuntimeError:
        client._db.execute("UPDATE entries SET is_deleted = 1 WHERE id IN (SELECT object_id FROM outbox WHERE kind = 'write')")
        raise


def _not_while_a_removal_waits(vault, entry, **what):
    if pending_states.rekey_batch(vault.db):
        raise RuntimeError("Wait until the removal has gone out.")
    return UPDATE(vault, entry, **what)


def _never_again(client, **how):
    """An own edit whose reply was lost comes back with this pull; after that the device takes nothing any more."""
    if client._db.get_meta("locked out"):
        raise RuntimeError("locked out")
    result = PULL(client, **how)
    if client._db.get_meta("reply lost") and not client._db.fetchone("SELECT 1 FROM outbox WHERE kind = 'write'"):
        client._db.set_meta("locked out", "1")
    return result


def _reply_noted(client):
    """Every push ends with a pull: only this tells the pull after a lost reply."""
    try:
        return PUSH(client)
    except Exception:
        client._db.set_meta("reply lost", "1")
        raise


RESOLVE, REMOVE, REKEY, PUSH = SyncClient.resolve_conflict, P.Program.remove, DEKManager.rekey_folder, SyncClient.push
UPDATE, PULL = Vault.update_entry, SyncClient.pull
PLANTED = {
    "an own earlier edit counts as a conflict": (
        SyncClient, "_own_sent_version", lambda *_: False,
        "edit again before the answer to the first one is there", (2, 1, "reply"), "the server has the shared item"),
    "a removal is stopped by an edit that waits": (
        P.Program, "remove", _not_while_an_edit_waits,
        "remove somebody while an edit of one's own waits", None, "on the server the shared item opens for"),
    "LEAK: a removal leaves the folder on its old key": (
        revocation, "_rekey_without", _no_new_key,
        "remove somebody who has an unsent edit", None, "on the server the shared item opens for"),
    "LEAK: the old folder key opens the new one on the server": (
        DEKManager, "rekey_folder", _archived_the_wrong_way,
        "remove somebody who has an unsent edit", None, "on the server the shared item opens for"),
    "LEAK: a removal whose new folder key got no answer never sends it": (
        revocation, "_rekey_not_sent", _forgotten,
        "remove somebody who has an unsent edit", (2, 2, "request"), "on the server the shared item opens for"),
    "LOST: a removed person's program throws away what the server refuses": (
        SyncClient, "push", _thrown_away,
        "remove somebody who has an unsent edit", None, "Boris's laptop shows the shared item"),
    "LOST: nobody can type while a removal waits to be sent": (
        Vault, "update_entry", _not_while_a_removal_waits,
        "tiny; mistake=sealed when typed; the harm", (2, 2, "request"), "the server has the shared item"),
    "LOST: \"keep mine\" keeps theirs": (
        SyncClient, "resolve_conflict", _theirs_instead,
        "edit at the same time, keep mine", None, "shows the shared item"),
}


@pytest.mark.parametrize("mistake", PLANTED)
def test_a_planted_mistake_turns_the_replay_red(monkeypatch, mistake):
    """The program follows the rules in these tellings (the test above); with the mistake it does not, and this is where."""
    place, name, wrong, story, lose, what = PLANTED[mistake]
    monkeypatch.setattr(place, name, wrong)
    found = Telling(server(), STORIES[story], lose).tell()
    assert found and what in found.what, found


def test_the_list_excuses_no_lock_out(monkeypatch):
    """Listed by its kind, "the device says something else for good" of one story would excuse it in every other one."""
    monkeypatch.setattr(SyncClient, "pull", _never_again)
    monkeypatch.setattr(SyncClient, "push", _reply_noted)
    found = {kind for _how, kind, _d in tell.__wrapped__("edit again before the answer to the first one is there").cuts}
    assert any(kind == "push" and what.startswith("for good: ") for kind, what in found - cuts_listed()), found


# ---------------------------------------------------------------- by hand


def write() -> list[str]:
    """Takes off the list what passes. A story that goes further now is noted at its new place, in the group of the package the
    program itself names or else in its old one: look whether that is still the right one. It adds nothing: while something differs
    that is not on the list, or a story differs earlier than before, it returns that and leaves the list alone."""
    now, was = {name: tell(name) for name in STORIES}, {name: int(re.match(r"step (\d+)", at)[1]) for name, at in stories_listed().items()}
    met = {kind for told in now.values() for _how, kind, _d in told.cuts}
    if new := [f"{name}: {where(t.first)}" for name, t in now.items() if t.first and t.first.step < was.get(name, t.first.step + 1)] + [
            f"a cut in {kind[0]!r}: {kind[1]}" for kind in sorted(met - cuts_listed())]:
        return new
    listed = groups()
    before = [(g, name, was) for g in listed for name, was in g["stories"].items()]
    for g in listed:
        g["stories"] = {}
        g["cuts"] = {kind: left for kind, whats in g["cuts"].items() if (left := [w for w in whats if (kind, w) in met])}
    for g, name, was in before:
        if first := now[name].first:
            named = next((other for other in listed if first.package and other["package"] == first.package), g)
            named["stories"][name] = where(first)
            if where(first) != was:
                print(f"MOVED, under {named['package']} now: {name}: {was} -> {where(first)}")
    NOT_YET.write_text(json.dumps([g for g in listed if g["stories"] or g["cuts"]], indent=1) + "\n", encoding="utf-8")
    return []


def main(command: str, words: str = "") -> int:
    logging.disable(logging.ERROR)
    if command == "write":
        new = write()
        print(*(f"NOT ON THE LIST, repair it: {n}" for n in new), *["Nothing is written."] * bool(new),
              f"LISTED = {len(stories_listed()) + len(cuts_listed())}", sep="\n")
        return bool(new)
    chosen = [name for name in STORIES if words in name]
    for name in chosen:
        first, cuts, left_out = tell(name)
        print(f"\n{name}: {'' if first else 'tells nothing' if tell(name).nothing(name) else 'passes'}")
        if left_out:
            print(f"  neither the rules nor the program offer step {', '.join(map(str, left_out))}")
        for how, d in ([("plainly", first)] if first else []) + [(how, d) for how, _, d in cuts]:
            print(f"  {how}\n    step {d.step}: {d.sentence}\n    {d.words()}")
    passing = [name for name in chosen if not tell(name).first]
    print(f"\n{len(passing)} of {len(chosen)} stories pass without a cut, {sum(tell(n).nothing(n) for n in passing)} of these without a step to tell")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
