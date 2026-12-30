"""R13 rekey-net, revisions 1 to 3: what the page's removal leaves behind is not lost.

An honest server, a network that fails once, and a server that lies during one
removal and is honest again. The first form of the net completed the removal
on the page where 298a1b4 refused it, and then lost what it had not taken along:

- a folder whose title does not open stayed on the old key, and every device
  that did not hold it yet refused it with all that is in it;
- items that go after their keys were only in the tab's memory: one lost
  request, and those of other members stayed on the old key for good;
- (revision 2) so did all the server refused then, whatever its reason: a
  folder a member renamed on every try, or anything after a false "conflict".
  They are work of the queue now, and every pull sends them;
- (revision 3) and so did those still in the removal's journal when the
  password was changed on another device: nobody was asked for the old one.
  Whatever sets them aside, they come back as what they were.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import pytest

from sezam import cli, key_vouchers, teamlog
from sezam.vault import revocation
from sezam.vault.schema import row_payload
from tests.key_changes import change_keys
from tests.restored_team import _sync
from tests.test_integration_client_server import PASSWORD, _client, _vault, server  # noqa: F401  (server: fixture)
from tests.test_r13_rekey_net import (
    _bad_item, _page, _password, _pw, _remove, _team, stay_lines, teamlog_of,
)
from tests.test_r13_d15_sa_web_lost_rekey import _sealed_with
from tests.test_r13_web_rebase_over_a_forged_move import _key_of
from tests.test_rekey_rebase_review8 import _server_object
from tests.test_review_web import pytestmark  # noqa: F401  (needs node)
from tests.web_tab import WebTab

LEFT = "admin.rekey_items_left"


@pytest.fixture
def network():
    """``network(url, hook)``: the way to the server. ``hook(method, path,
    body)`` answers None, "before" (the request never arrives), "after" (its
    reply is lost) or the (status, body) the server lies with."""
    servers = []

    def start(url, hook):
        up = urlparse(url)

        class Way(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                pass

            def _pass_on(self):
                body = self.rfile.read(int(self.headers.get("content-length") or 0))
                fate = hook(self.command, self.path, json.loads(body) if body[:1] == b"{" else {})
                if isinstance(fate, tuple):
                    self.send_response(fate[0])
                    data = json.dumps(fate[1]).encode()
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                if fate != "before":
                    way = http.client.HTTPConnection(up.hostname, up.port, timeout=60)
                    way.request(self.command, self.path, body or None, {
                        k: v for k, v in self.headers.items()
                        if k.lower() not in ("host", "connection", "content-length", "transfer-encoding")})
                    reply = way.getresponse()
                    data = reply.read()
                    way.close()
                if fate:
                    self.close_connection = True
                    self.connection.close()
                    return
                self.send_response(reply.status)
                for key, value in reply.getheaders():
                    if key.lower() not in ("content-length", "transfer-encoding", "connection"):
                        self.send_header(key, value)
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = _pass_on

        proxy = ThreadingHTTPServer(("127.0.0.1", 0), Way)
        proxy.daemon_threads = True
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        servers.append(proxy)
        return f"http://127.0.0.1:{proxy.server_address[1]}"

    yield start
    for proxy in servers:
        proxy.shutdown()
        proxy.server_close()


def _new_desktop(url, tmp_path):
    vault = _vault(tmp_path / "new desktop", "admin")
    cli._server_connect_flow(url, vault, PASSWORD)
    _client(vault, url).pull()
    return vault


def _sign_in(tab):
    answer = tab.do("login", username="admin", password=PASSWORD)
    assert answer["error"] is None, answer["error"]
    return {e["name"]: e.get("password") for e in answer["view"]["entries"]}


@pytest.mark.parametrize("what", ["the shared folder's title does not open", "title does not open"])
def test_a_folder_whose_title_does_not_open_is_not_lost(server, tmp_path, what):  # noqa: F811
    """An admin with the page only: a new sign-in and a new desktop still have
    the folder and what is in it, and it can be renamed."""
    url, db = server
    t = _team(url, tmp_path)
    folder = _bad_item(db, url, t, what)
    client = _client(t["laptop"], url)
    client.pull()
    z = t["laptop"].create_entry(folder, "z", _pw("below"))
    assert client.push()["conflicts"] == []
    page = _page(url, tmp_path)
    try:
        said = page.do("revoke", user_id=t["carol_id"])["alerts"]
    finally:
        page.kill()
    assert len(said) == 1 and said[0].startswith(LEFT) and folder in said[0], said
    assert not teamlog_of(db).members[t["carol_id"]].active
    new = teamlog.current_key(teamlog_of(db), t["fin"])
    assert bytes(_server_object(db, folder)["payload"])[3:29].decode() == new
    tab = WebTab(url, tmp_path / "new tab.log")
    try:
        seen = _sign_in(tab)
        assert (seen.get("x"), seen.get("z")) == ("v1", "below"), seen
        assert tab.do("save_object", mode="folder", id=folder, name="Named again")["error"] is None
    finally:
        tab.kill()
    desktop = _new_desktop(url, tmp_path)
    assert _password(desktop, z) == "below" and _password(desktop, t["x"]) == "v1"
    assert "Named again" in [node["name"] for node in desktop.list_nodes(None if folder == t["fin"] else t["fin"])]


FAILS = {
    # the request that fails, and how; None: the items' own
    "the keys never arrive": "before", "the keys' reply is lost": "after", "the removal's request": "before",
    "the items never arrive": "before", "the items' reply is lost": "after",
}


@pytest.mark.parametrize("fail", FAILS)
def test_items_that_go_after_their_keys_survive_a_lost_request(server, tmp_path, network, fail):  # noqa: F811
    """Alice is being removed and saves az twice meanwhile: the keys go
    without the items. The network fails once and the tab is closed; after a
    new sign-in the admin tries again. Nobody but the page can bring what
    Alice wrote."""
    url, db = server
    t = _team(url, tmp_path)
    alice, tries, cut = t["alice"], [], []
    ax, az = (alice.create_entry(t["fin"], name, _pw(name)) for name in ("ax", "az"))
    _client(alice, url).push()

    def saves(value):
        alice.update_entry(az, fields=_pw(value))
        assert az not in [c["id"] for c in _client(alice, url).push()["conflicts"]]  # (her audit records: refused)

    def hook(method, path, body):
        keys = method == "POST" and path == "/api/sync" and body.get("atomic_batch")
        if keys:
            tries.append({obj["id"] for obj in body["objects"]})
            if len(tries) <= 2:
                saves(f"edit {len(tries)}")
        if len(tries) < 3 or cut:
            return None
        items = method == "POST" and path == "/api/sync" and not keys
        if keys if "keys" in fail else method == "DELETE" if "removal" in fail else items:
            cut.append(1)
            return FAILS[fail]
        return None

    way = network(url, hook)
    page = _page(way, tmp_path)
    assert page.do("revoke", user_id=t["alice_id"])["alerts"][0].startswith("admin.revocation_failed")
    profile = page.close()
    assert cut and [az in ids for ids in tries] == [True, True, False]
    last = "edit 2"
    if fail == "the keys never arrive":  # so she writes on, and what waits is out of date
        last = "edit 3"
        saves(last)
    tab = WebTab(way, tmp_path / "again.log", idb=profile)
    try:
        _sign_in(tab)
        again = tab.do("revoke", user_id=t["alice_id"])
        assert again["error"] is None and again["alerts"] == [], again["alerts"]
    finally:
        tab.kill()
    assert not teamlog_of(db).members[t["alice_id"]].active
    new = teamlog.current_key(teamlog_of(db), t["fin"])
    assert {_sealed_with(_server_object(db, item)) for item in (t["x"], ax, az)} == {new}
    desktop = _new_desktop(url, tmp_path)
    assert [_password(desktop, item) for item in (t["x"], ax, az)] == ["v1", "ax", last]


NEW = "Another-Passw0rd-xyz!"


@pytest.mark.parametrize("held", [False, True], ids=["another device is new", "another device holds them"])
@pytest.mark.parametrize("fail", ["the keys never arrive", "the keys' reply is lost", "the removal's request"])
def test_items_in_a_journal_survive_a_password_changed_elsewhere(server, tmp_path, network, fail, held):  # noqa: F811
    """The keys went without the items, one request failed and the tab was
    closed; then the password was changed on another device. This browser asks
    for the old one, and everybody has everything, with nothing left unsent:
    what another device brought meanwhile is no conflict."""
    url, db = server
    t = _team(url, tmp_path)
    alice, tries, cut = t["alice"], [], []
    sub = alice.create_node("Sub", parent_id=t["fin"])
    alice.create_entry(sub, "z", _pw("below"))
    ax, az = (alice.create_entry(t["fin"], name, _pw(name)) for name in ("ax", "az"))
    _client(alice, url).push()
    other = t["laptop"]
    if held:
        _client(other, url).pull()

    def hook(method, path, body):
        keys = method == "POST" and path == "/api/sync" and body.get("atomic_batch")
        if keys:
            tries.append(1)
            if len(tries) <= 2:
                alice.update_entry(az, fields=_pw(f"edit {len(tries)}"))
                _client(alice, url).push()
        if len(tries) < 3 or cut or not (keys if "keys" in fail else method == "DELETE"):
            return None
        cut.append(1)
        return FAILS[fail]

    way = network(url, hook)
    page = _page(way, tmp_path)
    assert page.do("revoke", user_id=t["alice_id"])["alerts"][0].startswith("admin.revocation_failed")
    profile = page.close()
    if not held:
        other = _vault(tmp_path / "other", "admin")
        cli._server_connect_flow(url, other, PASSWORD)
    _client(other, url).pull()
    if held:  # a real change of an item that waits in the journal: newer, and nobody typed against it here
        other.update_entry(t["x"], fields=_pw("written there"))
        _client(other, url).push()
    change_keys(other, PASSWORD, NEW)
    other.unlock(NEW)
    _client(other, url).push()
    tab = WebTab(way, tmp_path / "again.log", idb=profile)
    try:
        signed_in = tab.do("login", username="admin", password=NEW, confirm=True)
        assert signed_in["error"] is None and len(signed_in["view"]["set_aside"]) == 1, signed_in["error"]
        assert not teamlog_of(db).members[t["alice_id"]].active  # finished without the old password
        assert tab.do("restore_set_aside", password=PASSWORD)["error"] is None
        last = tab.do("refresh")
        assert last["error"] is None
        assert [last["view"][name] for name in ("dirty", "conflicts", "set_aside")] == [[], [], []]
        queue = f"dirty_state:{last['view']['userId']}"
        assert queue not in json.dumps(tab.close()["keys"])
    finally:
        tab.kill()
    tab = WebTab(url, tmp_path / "new.log")
    try:
        seen = tab.do("login", username="admin", password=NEW)["view"]["entries"]
    finally:
        tab.kill()
    assert cut and {e["name"]: e.get("password") for e in seen} == {
        "x": "written there" if held else "v1", "z": "below", "ax": "ax", "az": "edit 2"}


def _renames_and_saves(t, url, folder, item):
    """A hook: Alice renames the folder and saves the item on each of the
    page's three tries, so that every batch but one without them is stale."""
    tries = []

    def hook(method, path, body):
        if method == "POST" and path == "/api/sync" and body.get("atomic_batch"):
            tries.append({obj["id"] for obj in body["objects"]})
            t["alice"].rename_node(folder, f"Sub {len(tries)}")
            t["alice"].update_entry(item, fields=_pw(f"edit {len(tries)}"))
            assert not {folder, item} & {c["id"] for c in _client(t["alice"], url).push()["conflicts"]}
    return hook, tries


@pytest.mark.parametrize("removed", ["alice", "carol"])
def test_a_folder_renamed_during_every_try_is_not_lost(server, tmp_path, network, removed):  # noqa: F811
    """Honest server. The folder goes over the copy that beat it, whoever
    wrote that. So does an item of the member who is out: no client brings
    hers. An item of one who stays is hers to bring, and her edit wins."""
    url, db = server
    t = _team(url, tmp_path)
    alice = t["alice"]
    sub = alice.create_node("Sub", parent_id=t["fin"])
    alice.create_entry(sub, "z", _pw("below"))
    az = alice.create_entry(t["fin"], "az", _pw("az"))
    _client(alice, url).push()
    hook, tries = _renames_and_saves(t, url, sub, az)
    page = _page(network(url, hook), tmp_path)
    try:
        said = page.do("revoke", user_id=t[f"{removed}_id"])["alerts"]
    finally:
        page.kill()
    assert [sub in ids for ids in tries] == [True, True, False]
    assert not teamlog_of(db).members[t[f"{removed}_id"]].active
    tab = WebTab(url, tmp_path / "new tab.log")
    try:
        seen = _sign_in(tab)
    finally:
        tab.kill()
    if removed == "alice":
        assert said == [] and seen == {"x": "v1", "z": "below", "az": "edit 2"}, (said, seen)
        return
    assert len(said) == 1 and said[0].startswith(LEFT) and az in said[0] and sub not in said[0], said
    assert seen == {"x": "v1", "z": "below"}, seen
    for _ in range(2):
        _sync(alice, url)
    assert _password(_new_desktop(url, tmp_path), az) == "edit 3"


def test_an_item_of_a_member_who_may_only_read_now_is_not_waited_for(server, tmp_path, network):  # noqa: F811
    """Alice, who stays, saves her item on each of the page's tries and may
    only read before she syncs: her client brings it no more, so the page's
    copy goes, as for a member who is out."""
    url, db = server
    t = _team(url, tmp_path)
    ax = t["alice"].create_entry(t["fin"], "ax", _pw("ax"))
    _client(t["alice"], url).push()
    tries = []

    def hook(method, path, body):
        if method == "POST" and path == "/api/sync" and body.get("atomic_batch"):
            tries.append(1)
            if len(tries) <= 3:
                t["alice"].update_entry(ax, fields=_pw(f"edit {len(tries)}"))
                _client(t["alice"], url).push()

    page = _page(network(url, hook), tmp_path)
    try:
        assert ax in page.do("revoke", user_id=t["carol_id"])["alerts"][0]
        laptop, client = t["laptop"], _client(t["laptop"], url)
        client.pull()
        revocation.grant_member(laptop, client, t["alice_id"], t["fin"], "read", confirm_fingerprint=lambda _f: True)
        _sync(laptop, url)
        assert page.do("refresh")["error"] is None
    finally:
        page.kill()
    assert teamlog_of(db).access[t["fin"]][t["alice_id"]] == "read"
    tab = WebTab(url, tmp_path / "new tab.log")
    try:
        assert _sign_in(tab) == {"x": "v1", "ax": "edit 2"}
    finally:
        tab.kill()


@pytest.mark.parametrize("then", ["the same tab", "a new sign-in", "another removal first"])
def test_a_server_that_lied_during_a_removal_took_nothing_for_good(server, tmp_path, network, then):  # noqa: F811
    """Two false 409s that name one item, then "conflict" for every item sent
    after its keys. Once the server is honest, one pull brings them all, also
    under the key of a removal made meanwhile, which nothing holds back; and
    nobody is removed a second time."""
    url, db = server
    t = _team(url, tmp_path)
    alice = t["alice"]
    sub = alice.create_node("Sub", parent_id=t["fin"])
    alice.create_entry(sub, "z", _pw("below"))
    ax = alice.create_entry(t["fin"], "ax", _pw("alices"))
    _client(alice, url).push()
    lies, tries, out = [True], [], []

    def hook(method, path, body):
        if method == "DELETE":
            out.append(path)
        items = [o["id"] for o in body.get("objects", []) if o["object_type"] in ("node", "entry")]
        if not lies or method != "POST" or path != "/api/sync" or not items:
            return None
        if not body.get("atomic_batch"):
            return 200, {"accepted": [], "conflicts": [{"id": item, "error": "conflict"} for item in items]}
        tries.append(items)
        if len(tries) > 2:
            return None
        return 409, {"detail": {"error": "Atomic batch conflict", "conflicts": [{"id": ax, "error": "conflict"}]}}

    way = network(url, hook)
    page = _page(way, tmp_path)
    try:
        said = page.do("revoke", user_id=t["alice_id"])["alerts"]
        assert len(said) == 1 and all(item in said[0] for item in (t["x"], sub, ax)), said
        if then == "another removal first":
            again = page.do("revoke", user_id=t["carol_id"])
            assert again["error"] is None or again["error"].startswith(LEFT), again["error"]
            assert not teamlog_of(db).members[t["carol_id"]].active
        lies.clear()
        if then == "a new sign-in":
            page = WebTab(way, tmp_path / "again.log", idb=page.close())
            _sign_in(page)
        else:
            assert page.do("refresh")["error"] is None
    finally:
        page.kill()
    new = teamlog.current_key(teamlog_of(db), t["fin"])
    assert {_sealed_with(_server_object(db, item)) for item in (t["x"], ax)} == {new}
    assert out == [f"/api/users/{t['alice_id']}"] + (
        [f"/api/users/{t['carol_id']}"] if then == "another removal first" else [])
    tab = WebTab(url, tmp_path / "new tab.log")
    try:
        assert _sign_in(tab) == {"x": "v1", "z": "below", "ax": "alices"}
    finally:
        tab.kill()


JOURNAL = """
    journal = null;
    state.outboxOps = [];
    globalThis.webOutboxOps = () => state.outboxOps;
    globalThis.changeWebOutboxOps = async change => { state.outboxOps = change([...state.outboxOps]); };
    globalThis.saveWebDirtyState = async (_objects, _conflicts, _s, ops) => { if (ops) state.outboxOps = ops; };
    globalThis.retiredFolderDekIds = () => new Set();
    const waiting = () => state.outboxOps.map(op => [op.kind, ...op.objects.map(o => o.id)]);
    globalThis.splitForPush = objects => [objects];
    globalThis.alert = message => calls.push(message);
    globalThis.t = (key, args) => (args?.items ? `${key} ${args.items}` : key);
    globalThis.encryptedPayloadDekId = o => o.dek;
    const all = n => ['DEK', 'ITEM'].map(id => ({
        ...obj(id === 'DEK' ? id + n : id, 10), object_type: id === 'DEK' ? 'dek' : 'entry', dek: 'DEK' + n }));
    let builds = 0;
    const landed = new Set();
    globalThis.pullAndBuildTree = async () => {
        state.syncObjects = Object.fromEntries([...landed].map(id => [id, {}]));
        await sendItemsAfterTheirKeys({});
    };
    globalThis.buildWebRekeyBatch = async () => (landed.size
        ? { objects: [], folders_rekeyed: 0, left_out: [] }
        : { objects: all(++builds), folders_rekeyed: 1, left_out: ['BAD'] });
    const fail = (status, more = {}) => Object.assign(new Error('E' + (status || 'net')), { status, ...more });
"""


def _journal(script):
    from tests.test_web_rekey_journal_too_large_r5s3 import FUNCTIONS, SETUP, _run

    return _run([*FUNCTIONS, "sendItemsAfterTheirKeys"], SETUP + JOURNAL + script)


@pytest.mark.parametrize("status", [None, 503, 429, 409, 422, 400, "conflict"])
def test_whatever_the_server_answers_the_items_wait_until_they_are_taken(status):
    """The removal is complete once its keys landed: nothing is left of it but
    the items, which any pull sends, and which remove nobody again."""
    out = _journal(f"const STATUS = {json.dumps(status)};" + """
        let down = true;
        globalThis.apiFetch = async (path, opts) => {
            if (opts.method === 'DELETE') { calls.push('DELETE'); return {}; }
            const ids = opts.body.objects.map(o => o.id);
            calls.push(ids.join(','));
            if (opts.body.atomic_batch !== false && ids.includes('ITEM')) {
                throw fail(409, { detail: { conflicts: [{ id: 'ITEM' }] } });
            }
            if (opts.body.atomic_batch === false && down) {
                if (STATUS !== 'conflict') throw fail(STATUS);
                return { accepted: [], conflicts: ids.map(id => ({ id, error: 'conflict' })) };
            }
            ids.filter(id => id.startsWith('DEK')).forEach(id => landed.add(id));
            return { accepted: ids.map(id => ({ id })), conflicts: [] };
        };
        const first = await attempt(() => finishWebRevocation('BOB', {}));
        const held = [journal, waiting()];
        down = false;
        await pullAndBuildTree();
        return { first, held, after: waiting(), calls };
    """)
    told = [f"{LEFT}  (BAD),  (ITEM)"] if status == "conflict" else []
    assert out["first"] == (None if told else f"E{status or 'net'}"), out
    assert out["held"] == [None, [["item", "ITEM"]]] and out["after"] == [], out
    assert out["calls"] == ["DEK1,ITEM", "DEK2,ITEM", "DEK3", "DELETE", "clear", "ITEM", *told, "ITEM"], out


BASE = {"version": 3, "payload_hash": "h3", "dek": "OLD", "signer": "OUT"}


@pytest.mark.parametrize("kind, copy, refused, sent, left", [
    ("entry", None, False, [4, 3, "h3"], 0),  # not seen here: as it was built
    ("entry", {}, False, [4, 3, "h3"], 0),  # the copy it was built on
    ("entry", {"signer": "IN"}, True, [4, 3, "h3"], 0),
    ("entry", {"payload_hash": "other"}, True, [4, 3, "other"], 0),
    # taken, on a key in use or deleted: another device settled it
    ("entry", {"version": 4, "payload_hash": "h4", "dek": "NEW"}, False, None, 0),
    ("entry", {"version": 4, "is_deleted": 1}, False, None, 0),
    # the same two copies when the log takes neither
    ("entry", {"version": 4, "payload_hash": "h4", "dek": "NEW"}, True, [5, 4, "h4"], 0),
    ("entry", {"version": 4, "is_deleted": 1}, True, [5, 4, "h3"], 0),
    ("entry", {"version": 6, "payload_hash": "h6", "dek": None}, False, [7, 6, "h6"], 0),  # names no key
    ("entry", {"version": 4, "payload_hash": "h4"}, True, [5, 4, "h4"], 0),  # by a member who is out
    ("entry", {"version": 4, "payload_hash": "h4"}, False, [5, 4, "h4"], 0),
    ("entry", {"version": 4, "payload_hash": "h4", "signer": "WHO"}, True, None, 1),  # no member of this log
    ("entry", {"version": 4, "payload_hash": "h4", "signer": "READS"}, True, [5, 4, "h4"], 0),  # may not write there now
    ("entry", {"version": 4, "payload_hash": "h4", "signer": "READS", "dek": "OWN"}, True, None, 1),  # in a tree of her own
    # by one who is in: the item is hers to bring, the folder goes over a copy
    # on the replaced key only (one she moved is on the key of another tree)
    ("entry", {"version": 4, "payload_hash": "h4", "signer": "IN"}, True, None, 1),
    ("node", {"version": 4, "payload_hash": "h4", "signer": "IN"}, True, [5, 4, "h4"], 0),
    ("node", {"version": 4, "payload_hash": "h4", "signer": "IN", "dek": "OPS"}, True, None, 1),
    ("node", {"version": 2**31 - 1, "payload_hash": "h4"}, True, None, 1),  # no version is left above it
])
def test_over_which_copy_an_item_follows_its_key(kind, copy, refused, sent, left):
    out = _rule(kind, copy, refused, "sealed")
    assert out["sent"] == ([sent] if sent else []) and out["left"] == left, out
    assert out["count"] == 1 - left


@pytest.mark.parametrize("seal", ["null", "item"])
def test_an_item_whose_key_is_not_here_yet_waits(seal):
    out = _rule("entry", {"version": 4, "payload_hash": "h4"}, True, seal)
    assert out == {"sent": [], "left": 1, "count": 0}


def test_no_item_goes_by_a_log_the_page_refused():
    out = _rule("entry", {"version": 4, "payload_hash": "h4"}, True, "sealed", "state.teamLogRefusal = new Error('no');")
    assert out == {"sent": [], "left": 1, "count": 0}


def _rule(kind, copy, refused, seal, more=""):
    now = None if copy is None else {**BASE, **copy}
    return _journal(f"const NOW = {json.dumps(now)}, REFUSED = {json.dumps(refused)}, KIND = '{kind}';" + """
        const sent = [];
        globalThis.retiredFolderDekIds = () => new Set(['OLD']);
        globalThis.resealUnderFolderSuccessor = async (item, version, context) => {
            const sealed = context.over ? { id: item.id, version, payload: 'again' } : item;
            return SEAL;
        };
        globalThis.apiFetch = async (path, opts) => {
            opts.body.objects.forEach(o => sent.push([o.version, o.base_version, o.base_payload_hash]));
            return { accepted: opts.body.objects };
        };
        state.teamLog = { team: { members: { IN: { active: true }, READS: { active: true }, OUT: { active: false } },
            dekIndex: { OLD: ['FIN', 0], NEW: ['FIN', 1], OPS: ['OPS', 0] } } };
        globalThis.SezamTeamLog = { mayWrite: (_team, folder, who) => {
            if (!folder) throw new Error('no folder');
            return who === 'IN';
        } };
        state.syncObjects = NOW && !REFUSED ? { I: NOW } : {};
        state.refusedCopies = NOW && REFUSED ? { I: { copy: NOW } } : {};
        state.outboxOps = [{ kind: 'rekey', objects: [] }, { kind: 'item', objects: [
            { id: 'I', object_type: KIND, version: 4, base_version: 3, base_payload_hash: 'h3', payload: 'p' }] }];
        MORE
        const count = await sendItemsAfterTheirKeys({});
        return { sent, left: state.outboxOps.length - 1, count };
    """.replace("SEAL", seal).replace("MORE", more))


def test_waiting_items_of_two_tabs_and_of_an_old_password_stay():
    """One record holds the queue of every tab: each tab's items stay in it.
    A password changed on another device sets it aside; the old one brings
    the items back as unsent changes."""
    from tests import test_review13_web_queue as tabs, test_web_set_aside_records_272 as aside
    from tests.test_review_web import _run

    item = "const item = id => ({ kind: 'item', objects: [{ id, object_type: 'entry', version: 2, payload: 'cA==' }] });"
    out = _run(tabs.FUNCTIONS, "(async () => {" + tabs.TABS + item + """
        const a = await openTab(), b = await openTab();
        await inTab(a, () => saveWebDirtyState(state.outbox, state.syncConflicts, sodium, [removal, item('I1')]));
        await inTab(b, () => saveWebDirtyState(state.outbox, state.syncConflicts, sodium, [item('I2')]));
        return (await loadWebDirtyState(sodium)).ops.map(op => op.revoked_user_id || op.objects[0].id);
    })()""")
    assert out == ["BOB", "I1", "I2"]
    # The harness's queue with nothing in it but one waiting item.
    script = aside.SET_ASIDE_CHANGES.replace(
        "await saveWebDirtyState(queued, {}, sodium);",
        item + "await saveWebDirtyState({}, {}, sodium, [item('I1')]);")
    assert "item('I1')" in script
    out = _run(aside.CHANGES, f"(async () => {{ {aside.CONSTANTS}\n{script}" + """
        const offered = (await listSetAsideRecords()).changes;
        state.outbox = {}; state.outboxOps = [];
        const count = await restoreSetAsideWebChanges(offered[0], 'old-pw', sodium);
        const { objects, ops } = await loadWebDirtyState(sodium);
        return [count, Object.keys(objects), ops, state.outboxOps];
    })()""")
    waits = [{"kind": "item", "objects": [{"id": "I1", "object_type": "entry", "version": 2, "payload": "cA=="}]}]
    assert out == [1, [], waits, waits]


@pytest.mark.parametrize("known", ["syncObjects", "fullPullHeld"])
def test_what_the_old_password_brings_back_of_a_removal(known):
    """Of a journal the items whose keys the server has (a full pull may still
    be due): the others the removal, made again, seals itself. They stay
    apart from the edits, and an edit queued over a waiting item wins; so
    does what this session queued since."""
    from tests import test_web_set_aside_records_272 as aside
    from tests.test_review_web import _run

    script = aside.SET_ASIDE_CHANGES.replace("await saveWebDirtyState(queued, {}, sodium);", """
        const obj = (id, dek, payload = 'cA==') => ({ id, object_type: 'entry', version: 2, dek, payload });
        const item = o => ({ kind: 'item', objects: [o] });
        const removal = { kind: 'rekey', revoked_user_id: 'BOB', phase: 'prepared', objects: [] };
        await saveWebDirtyState({ I3: obj('I3', 'NEW', 'edit') }, {}, sodium, [
            { ...removal, alone: [obj('I1', 'NEW'), obj('I2', 'LOST'), obj('I4', 'NEW')] },
            item(obj('I3', 'NEW'))]);""")
    assert "alone: [obj(" in script
    out = _run(aside.CHANGES, f"(async () => {{ {aside.CONSTANTS}\n{script}" + """
        encryptedPayloadDekId = o => o.dek;
        state.syncObjects = null; state.fullPullHeld = null;
        state.KNOWN = { NEW: {} };
        const now = item(obj('I4', 'NEW', 'now'));
        state.outbox = {}; state.outboxOps = [now];
        const count = await restoreSetAsideWebChanges(staleId, 'old-pw', sodium);
        const { objects, ops } = await loadWebDirtyState(sodium);
        return [count, Object.values(objects).map(o => [o.id, o.payload]),
            ops.map(op => op.objects.map(o => [o.id, o.payload])).flat()];
    })()""".replace("KNOWN", known))
    assert out == [3, [["I3", "edit"]], [["I1", "cA=="], ["I4", "now"]]]


def test_a_journal_with_only_waiting_items_still_asks_for_the_old_password():
    from tests import test_web_set_aside_records_272 as aside
    from tests.test_review_web import _run

    script = aside.SET_ASIDE_CHANGES.replace("await saveWebDirtyState(queued, {}, sodium);", """
        await saveWebDirtyState({}, {}, sodium, [{ kind: 'rekey', revoked_user_id: 'BOB', phase: 'prepared',
            objects: [], alone: WAITING }]);""")
    for waiting, asked in (("[{ id: 'I1' }]", 1), ("[]", 0)):
        assert _run(aside.CHANGES, f"(async () => {{ {aside.CONSTANTS}\n{script.replace('WAITING', waiting)}" + """
            return (await listSetAsideRecords()).changes.length;
        })()""") == asked


def test_a_removal_whose_reply_was_lost_still_names_what_it_left():
    """The rebuilt batch is empty; what the one that landed left is named."""
    out = _journal("""
        let lost = false;
        globalThis.apiFetch = async (path, opts) => {
            if (opts.method === 'DELETE') return {};
            if (landed.size) throw fail(409);
            landed.add('DEK1');
            throw fail(undefined);
        };
        const first = await attempt(() => finishWebRevocation('BOB', {}));
        const again = await attempt(() => finishWebRevocation('BOB', {}));
        return { first, again, calls };
    """)
    assert out["first"] == "Enet" and out["again"] is None, out
    assert out["calls"] == ["clear", f"{LEFT}  (BAD)"]


# ── The desktop takes an item whatever its frame says ──

def _alice_sends(t, url, db, item, payload):
    """One ordinary request of Alice's: a new version of her item."""
    row, digest = _server_object(db, item), hashlib.sha256(payload).hexdigest()
    version = row["version"] + 1
    signature = t["alice"].keypair.to_nacl_signing_key().sign(key_vouchers.signed_message(
        item, "entry", row["parent_ref"], None, 0, version, digest)).signature
    reply = _client(t["alice"], url)._request("POST", "/api/sync", {"objects": [{
        "id": item, "object_type": "entry", "payload": base64.b64encode(payload).decode(),
        "parent_ref": row["parent_ref"], "target_user_id": None, "version": version, "is_deleted": 0,
        "payload_hash": digest, "signature": signature.hex(), "base_version": row["version"],
        "base_payload_hash": row["payload_hash"]}], "atomic_batch": False, "key_epoch": 0}, auth=True)
    assert [obj["id"] for obj in reply["accepted"]] == [item], reply


@pytest.mark.parametrize("held", [True, False])
@pytest.mark.parametrize("too_large_by", [1, 2**31])
def test_an_item_whose_frame_does_not_fit_stops_no_removal(server, tmp_path, held, too_large_by):  # noqa: F811
    """The length before the item's name says more than there is. Every pull
    raised on it, so Alice, who sent it, could not even be removed."""
    url, db = server
    t = _team(url, tmp_path)
    laptop, client = t["laptop"], _client(t["laptop"], url)
    y = t["alice"].create_entry(t["fin"], "y", _pw("a"))
    _client(t["alice"], url).push()
    if held:
        for vault in (laptop, t["bob"]):
            _client(vault, url).pull()
    payload = bytes(_server_object(db, y)["payload"])
    _alice_sends(t, url, db, y, (len(payload) - 4 + too_large_by).to_bytes(4, "big") + payload[4:])
    _remove(t, url, "alice", _key_of(laptop, t["fin"]))
    assert [line for line in stay_lines(laptop.db) if y in line and "does not open" in line]
    _client(t["bob"], url).pull()
    assert _password(t["bob"], t["x"]) == "v1"
    laptop.delete_entry(y)  # what the admin is told to do
    for vault in (laptop, t["bob"]):
        assert y not in [c["id"] for c in _sync(vault, url)["conflicts"]]
    assert _server_object(db, y)["is_deleted"] and stay_lines(laptop.db) == []
    client.full_resync(confirmed=True)
    revocation.revoke_member(laptop, client, t["bob_id"])


@pytest.mark.parametrize("data", [b"\0\0\0\1", b"\xff\xff\xff\xff"])
def test_an_item_with_four_bytes_of_data_is_deleted_as_told(server, tmp_path, data):  # noqa: F811
    """Its name part is right and four bytes follow: those were read as the
    length held in the data's place, so the row was not the server's copy any
    more. The delete was a conflict and every later sync raised."""
    url, db = server
    t = _team(url, tmp_path)
    laptop, client = t["laptop"], _client(t["laptop"], url)
    y = t["alice"].create_entry(t["fin"], "y", _pw("a"))
    _client(t["alice"], url).push()
    client.pull()
    payload = bytes(_server_object(db, y)["payload"])
    _alice_sends(t, url, db, y, payload[:4 + int.from_bytes(payload[:4], "big")] + data)
    _remove(t, url, "alice", _key_of(laptop, t["fin"]))
    assert [line for line in stay_lines(laptop.db) if y in line and "delete it" in line]
    held = laptop.db.fetchone("SELECT encrypted_meta, encrypted_data FROM entries WHERE id = ?", (y,))
    assert row_payload(*held) == bytes(_server_object(db, y)["payload"])  # the server's copy, byte for byte
    laptop.delete_entry(y)
    for _ in range(2):
        assert y not in [c["id"] for c in _sync(laptop, url)["conflicts"]]
    assert _server_object(db, y)["is_deleted"] and stay_lines(laptop.db) == []
    revocation.revoke_member(laptop, client, t["bob_id"])
    assert not teamlog_of(db).members[t["bob_id"]].active
