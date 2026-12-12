import json, os, pytest
from tests import property_seeds
from tests.test_sync_state_machine import SecondAdminMachine, TeamLogMachine, loopback_server  # noqa
HERE = os.path.dirname(__file__)
NAMES = os.environ.get("PROGS", "sa90 sa91 sa92 sa93").split()
@pytest.mark.parametrize("name", NAMES)
def test_prog(loopback_server, name):
    M = SecondAdminMachine if name.startswith("sa") else TeamLogMachine
    M.server = loopback_server
    steps = json.load(open(os.path.join(HERE, f"rec_d9_{name}.json")))["all_steps"]
    n = int(os.environ.get("CUT", "0")) or len(steps)
    property_seeds.replay_program(M, {"steps": steps[:n], "target": M.__name__, "file": "test_sync_state_machine.py", "name": name})
