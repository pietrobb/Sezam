"""Review f474fc4 R18 common rule: no message offers a way out that is not there.

'sezam status' lists each pending state with the command that ends it
(pending_states.PendingState.resolve), and sync errors name the command to
run. The state machines run those ways out at every settle and
test_pending_states_status runs each one; this checks that every command a
message of the desktop code names ('sezam <command>' in a string, not in a
docstring) is a command of the CLI. Before, the held-for-key-change state
and its pull warning sent the user to 'sezam sync', the waiting grants to
'sezam revoke USER_ID' and a log the device left to 'sezam team-log found';
none of them exists ('sezam pull' asks about a key change, 'sezam
revoke-user' revokes, 'sezam team-log init' founds the log).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

import click

import sezam
from sezam import cli

NAMED = re.compile(r"sezam ((?:[a-z][a-z\-]*)(?: [a-z][a-z\-]*)?)")


def _resolves(words: list[str]) -> bool:
    command: click.Command = cli.main
    ctx = click.Context(cli.main)
    for word in words:
        if not isinstance(command, click.Group):
            return True  # the rest are arguments
        command = command.get_command(ctx, word)
        if command is None:
            return False
    return True


def _message_strings(tree: ast.AST):
    docstrings = {
        id(node.body[0].value) for node in ast.walk(tree)
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        and node.body and isinstance(node.body[0], ast.Expr)
        and isinstance(node.body[0].value, ast.Constant)
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            yield node


def test_every_command_a_message_names_exists():
    root = Path(sezam.__file__).parent
    named: dict[str, str] = {}
    for path in sorted(root.rglob("*.py")):
        for node in _message_strings(ast.parse(path.read_text(encoding="utf-8"))):
            for name in NAMED.findall(node.value):
                named.setdefault(name, f"{path.relative_to(root)}:{node.lineno}")
    assert len(named) >= 20, named  # the pattern still finds them
    missing = {f"sezam {name}": where for name, where in sorted(named.items()) if not _resolves(name.split())}
    assert not missing, f"messages name commands the CLI does not have: {missing}"
