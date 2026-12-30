"""Review 10 (c02cc47) section 8.4: the code metrics only fall.

'except Exception' went 160 -> 167 and empty catches 96 -> 103 in one round,
with nothing stopping either. scripts/metrics_ratchet.py counts them (and the
personal-tree functions, the no-log/pre-log references, the team log replays
outside the core) against docs/METRICS_RATCHET.json: a rise needs an entry
with where and why, a fall lowers the baseline.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


def _mr():
    import metrics_ratchet

    return metrics_ratchet


def test_the_tree_is_within_the_ratchet():
    mr = _mr()
    assert mr.problems(mr.load(), mr.counts()) == []


def test_every_metric_has_a_baseline_and_says_what_it_counts():
    mr = _mr()
    register = mr.load()
    assert set(register) == {m.name for m in mr.METRICS}
    assert all(register[m.name]["what"] for m in mr.METRICS)


def test_a_rise_needs_an_entry_and_a_fall_lowers_the_baseline():
    mr = _mr()
    register, now = mr.load(), mr.counts()
    rose = dict(now, except_exception=now["except_exception"] + 1)
    assert any("except_exception rose" in p for p in mr.problems(register, rose))

    allowed = copy.deepcopy(register)
    allowed["except_exception"]["exceptions"].append(
        {"where": "src/sezam/x.py:f", "reason": "the OS raises anything here"})
    assert mr.problems(allowed, rose) == []
    allowed["except_exception"]["exceptions"][-1]["reason"] = " "
    assert any("without 'where' and 'reason'" in p for p in mr.problems(allowed, rose))

    fell = dict(now, swallowing_catch_js=register["swallowing_catch_js"]["baseline"] - 1)
    assert any("swallowing_catch_js fell" in p for p in mr.problems(register, fell))
    assert mr.problems(mr.update(copy.deepcopy(register), fell), fell) == []


def test_no_metric_allows_more_than_review_10_counted():
    """R11-P2-3: the baselines were set after the counts grew (except
    Exception 190 at c02cc47, 193 allowed). What c02cc47 counted, with the
    patterns used now, is the ceiling; a registered exception counts in it."""
    at_c02cc47 = {
        "except_exception": 190, "swallowing_catch_js": 32, "swallowing_catch_dart": 45,
        "personal_tree_functions": 4, "no_log_and_pre_log": 20, "team_log_replays_outside_core": 21,
        # Counted from b896ea5 on (110, 34, 26), where the simplification of the team, key
        # and password changes began.
        "stored_side_notes": 106, "stored_operations": 32, "waiting_states": 24,
    }
    register = _mr().load()
    allowed = {name: entry["baseline"] + len(entry["exceptions"]) for name, entry in register.items()}
    assert {name: n for name, n in allowed.items() if n > at_c02cc47[name]} == {}


def test_a_registered_exception_leaves_no_room_once_it_goes():
    """R11-P2-3: with one exception registered, a count one below the
    allowed number passed as 'within' and the gain was not kept."""
    mr = _mr()
    register = {"except_exception": {"what": "x", "baseline": 10,
                                     "exceptions": [{"where": "a.py:f", "reason": "the OS raises anything"}]}}
    assert mr.problems(register, {"except_exception": 11}) == []
    assert any("except_exception fell" in p for p in mr.problems(register, {"except_exception": 10}))
    lowered = mr.update(copy.deepcopy(register), {"except_exception": 10})
    assert lowered["except_exception"]["baseline"] == 9
    assert mr.problems(lowered, {"except_exception": 10}) == []


def test_the_no_log_metric_sees_every_name_of_the_mode():
    """R11 part 3: it looked for NO_LOG alone, so NO_LOG_WRITES_META and
    _NO_LOG_GRANT, the mode's last names, were not counted."""
    pattern = {m.name: m for m in _mr().METRICS}["no_log_and_pre_log"].pattern
    for text in ("NO_LOG", "NO_LOG_WRITES_META", "_NO_LOG_GRANT", "noLog", "pre-log", "preLog"):
        assert _mr().re.search(pattern, text), text


def test_the_patterns_see_what_they_name():
    mr = _mr()
    by = {m.name: mr.re.compile(m.pattern) for m in mr.METRICS}
    assert by["except_exception"].search("    except Exception as exc:\n")
    assert by["except_exception"].search("except (Exception, KeyError):")
    assert not by["except_exception"].search("except ValueError:")
    js = by["swallowing_catch_js"]
    for text in ("catch {}", "catch (_) { /* fire and forget */ }", "catch {\n  return null;\n}",
                 "catch (e) { return false; }", ".catch(() => {})", ".catch(() => null)"):
        assert js.search(text), text
    for text in ("catch (e) { throw wrap(e); }", "catch (e) {\n  console.warn(e);\n}"):
        assert not js.search(text), text
    dart = by["swallowing_catch_dart"]
    assert dart.search("} catch (_) {}") and dart.search("on X catch (e) {\n  // gone\n}")
    assert not dart.search("} catch (e) {\n  rethrow;\n}")
    assert by["personal_tree_functions"].search("function webPersonalTree(nodes, syncObjects) {")
    assert by["team_log_replays_outside_core"].search("def replay_team_log(records):")


def test_what_the_desktop_stores_beside_its_rows_is_counted_once_each():
    """The simplification (step 3): a side note, a stored operation and a
    waiting state live across a request, and every failure combination was
    made of them. A new one of any form raises its count; naming one again
    does not."""
    mr = _mr()
    metrics = {m.name: m for m in mr.METRICS if m.distinct}

    def names(name: str, text: str) -> set[str]:
        return mr.named(metrics[name], text)

    assert names("stored_side_notes", (
        'NEW_META = "new"\nTYPED_META: str = "typed"\n'
        'db.set_meta("literal", "1")\ndb.set_meta_json(\n    "listed", [])\n'
        'db.set_meta(notes.OTHER_KEY, "1")\ndb.set_meta("literal", "0")\n'
        'db.get_meta(NEW_META)\nif NEW_META == key:\n'
    )) == {"NEW_META", "TYPED_META", "literal", "listed", "OTHER_KEY"}
    assert names("stored_operations", (
        'WRITE = "write"\nNEW_KIND = "new_kind"\nQUEUED = "queued"\n\ndef put(db):\n'
        'CREATE TABLE IF NOT EXISTS journal (\n'
    )) == {"WRITE", "NEW_KIND", "journal"}
    assert names("waiting_states", (
        'PendingState(\n    "new_state", "x")\nPendingState("new_state", "y")\nPendingState(NAMED, "z")\n'
    )) == {"new_state", "NAMED"}

    register, now = mr.load(), mr.counts()
    for name in metrics:
        assert any(f"{name} rose" in p for p in mr.problems(register, dict(now, **{name: now[name] + 1})))
