"""Review c02cc47 (R17, open from review 9): an equivocation was reported
only on the desktop, and there only in the log.

The server serving a version a device holds with other signed content (core
pull::against_held "equivocation") is proof that it lies. The desktop logged it
and put it in the pull result, but no warning named it; the web and the phone
kept the copy held without a word. Every client now tells the user, in the same
words (mobile/test/r17_r9s_equivocation_test.dart for the phone).
"""

from __future__ import annotations

from sezam.vault.sync_common import pull_warnings
from tests.test_review_web import _function, _run, pytestmark  # noqa: F401

WANT = (
    "EQUIVOCATION: the server served 2 item(s) at a version this device holds, signed with other "
    "content; the copy held was kept. The server is not to be trusted: 01AAA, 01BBB"
)


def test_the_desktop_warns_of_an_equivocation():
    result = {"equivocations": [{"id": "01BBB", "type": "entry"}, {"id": "01AAA", "type": "node"}]}
    assert WANT in pull_warnings(result)


def test_the_web_decides_and_warns_alike():
    script = """
      const held = { id: 'X', object_type: 'entry', version: 5, payload_hash: 'h5', is_deleted: 0, commit_seq: 40 };
      const pulled = { id: 'X', object_type: 'entry', version: 5, payload_hash: 'h5' };
      return [
        webHeldDecision(held, { ...pulled, parent_ref: 'P' }, 10),
        webHeldDecision(held, pulled, 10),
        webHeldDecision(held, { ...pulled, version: 4 }, 10),
        webHeldDecision(held, { ...pulled, version: 6 }, 10),
        webEquivocationWarning(['01BBB', '01AAA']),
      ];
    """
    got = _run(["webHeldDecision", "webEquivocationWarning"], f"(async () => {{ {script} }})()")
    assert got == ["equivocation", "same", "keep_held", "apply", WANT]
    pull = _function("pullAndBuildTreeLocked")
    told = pull.index("alert(warning)")
    # Package 3.2: the second version of a copy an open question names is told
    # too (reconcileWebDirtyState finds it, and changes nothing by itself);
    # the user is told before anything of the pull is kept.
    assert pull.index("equivocated.push(...reconciledDirtyState.twoVersions)") < pull.index(
        "webEquivocationWarning(equivocated)") < told < pull.index("await saveWebDirtyState(")
