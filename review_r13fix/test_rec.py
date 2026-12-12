import json, os, pytest
from zz13 import rec
from tests.test_sync_state_machine import loopback_server  # noqa
NAMES = os.environ.get("PROGS", "sa0 sa2 sa3").split()
@pytest.mark.parametrize("name", NAMES)
def test_rec(loopback_server, name):
    M = rec.MACH[name[:2]]
    M.server = loopback_server
    steps, err = rec.record(M, rec.BLOBS[name])
    out = os.path.join(os.path.dirname(__file__), f"rec_{name}.json")
    # hypothesis replays the failing example several times; keep the last run
    json.dump({"all_steps": steps}, open(out, "w"), indent=1, default=repr)
    print("RECORDED", name, len(steps), "steps; error:", type(err).__name__, str(err)[:300])
