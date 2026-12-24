"""An honest server loses the end of its team log, and with it the GRANT that
authorized a member's real write (R13 lost-grant; int9-fix review 2 R3, review
3 R4 and R5, r1-memberwrite review 1 N3).

``set_up`` plays it up to the point where the admin removes somebody:

1. The admin's laptop shares; the admin's second desktop (``short``) pulls the
   log and stops there; an old tab of the admin's page, when asked for, opens.
2. The laptop makes the grant (``grant``) and Dave writes with it (``write``).
3. The server loses its log (restored from an older copy) and ``short`` puts
   its shorter copy back. Nothing of Dave's write is authorized by that log.

Then ``remove`` lets a device that knows only that log remove Carol or Dave.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
from types import SimpleNamespace

from sezam import cli, key_vouchers, teamlog
from sezam.crypto.aead import BlobKind, encrypt, parse_envelope
from sezam.models import bytes_to_ulid, ulid_to_bytes
from sezam.vault import revocation
from sezam.vault.sealed import open_sealed
from tests.test_integration_client_server import PASSWORD, _client, _vault
from tests.test_r13_d15_sa_web_lost_rekey import _state, _sync
from tests.test_r13_rotation_meets_a_key_the_log_lost import _join, _lose_the_log
from tests.test_rollback_commit_token_sm7 import _folder, _two_devices
from tests.web_tab import WebTab

PAGES = ["new tab", "old tab", "old tab reloaded"]
CLIENTS = [*PAGES, "short desktop"]
# What the lost records gave Dave, and what he did with it.
GRANTS = ["raised", "joined", "other folder", "moved in"]


def pw(value: str) -> list[dict]:
    return [{"key": "password", "value": value, "sensitive": True}]


def set_up(server, tmp_path, monkeypatch, *, grant="raised", page=None, laptop_saw=False, before_loss=None):
    url, db = server
    laptop, short = _two_devices(url, tmp_path)
    client = _client(laptop, url)
    folder = _folder(laptop)
    ops = laptop.create_node("Ops")
    client.push()
    run = SimpleNamespace(url=url, db=db, laptop=laptop, short=short, folder=folder, ops=ops, tmp_path=tmp_path,
                          tabs=[], ids={}, vaults={}, items={}, folders={folder: "F", ops: "Ops"}, grant=grant)
    for name in ("dave", "carol", "bob"):
        run.ids[name], run.vaults[name] = _join(url, client, tmp_path, monkeypatch, name)
    run.members = {**run.vaults}
    dave, dave_id = run.vaults["dave"], run.ids["dave"]
    for where in (folder, ops):
        _give(run, "carol", where, "write")
        _give(run, "bob", where, "read")
    x_by_admin = grant in ("raised", "joined")
    if grant == "raised":
        _give(run, "dave", folder, "read")
    elif grant == "other folder":
        _give(run, "dave", folder, "write")
        _give(run, "dave", ops, "read")
    elif grant == "moved in":
        _give(run, "dave", folder, "read")
        _give(run, "dave", ops, "write")
    if x_by_admin:
        run.items["x"] = laptop.create_entry(folder, "x", pw("v1"))
        client.push()
        # The page's "others may edit" box (unsigned, the edit UI's hint and the server's rule).
        row(run, "x")["write_policy"] = "shared"
    else:
        _sync(dave, url)
        home = folder if grant == "other folder" else ops
        run.sub = dave.create_node("Sub", parent_id=home)
        run.folders[run.sub] = "Sub"
        run.items["x"] = dave.create_entry(run.sub, "x", pw("v1"))
        _sync(dave, url)
    for vault in (laptop, run.vaults["bob"], short):
        _sync(vault, url)  # the short log ends here
    run.k1 = {f: teamlog.current_key(_state(db), f) for f in (folder, ops)}
    if page and page != "new tab":
        run.tabs.append(WebTab(url, tmp_path / "old.log"))
        assert run.tabs[-1].do("login", username="admin", password=PASSWORD)["error"] is None
    # The records the server loses, and Dave's writes under them.
    _give(run, "dave", ops if grant == "other folder" else folder, "write")
    _sync(dave, url)
    if x_by_admin:
        dave.update_entry(run.items["x"], fields=pw("dave-edit"))
        run.items["made"] = dave.create_entry(folder, "made", pw("dave-made"))
    else:
        dave.move_node(run.sub, ops if grant == "other folder" else folder)
        dave.update_entry(run.items["x"], fields=pw("dave-edit"))
        run.items["made"] = dave.create_entry(run.sub, "made", pw("dave-made"))
    _sync(dave, url)
    run.written = {name: dict(row(run, name)) for name in run.items}
    assert {r["signature_user_id"] for r in run.written.values()} == {dave_id}
    if laptop_saw:
        _sync(laptop, url)
        assert reads(laptop, run)["x"] == "dave-edit"
    if before_loss:
        before_loss(run)
    _lose_the_log(db)
    _sync(short, url)  # its shorter copy goes back
    assert not teamlog.may_write(_state(db), ops if grant == "other folder" else folder, dave_id)
    if page == "new tab":
        run.tabs.append(WebTab(url, tmp_path / "new.log"))
        assert run.tabs[-1].do("login", username="admin", password=PASSWORD)["error"] is None
    elif page:
        assert run.tabs[-1].do("refresh")["error"] is None
        if page == "old tab reloaded":
            idb = run.tabs[-1].close()
            run.tabs.append(WebTab(url, tmp_path / "reload.log", idb=idb))
            assert run.tabs[-1].do("login", username="admin", password=PASSWORD)["error"] is None
    return run


def set_up_forged(server, tmp_path, monkeypatch, who: str):
    """Nothing is lost here. Dave was never a writer of F ("a reader"), was
    lowered to read, or was removed; ``run.forge_key`` is a key of F he holds.
    Every device has pulled that log."""
    url, db = server
    laptop, short = _two_devices(url, tmp_path)
    client = _client(laptop, url)
    folder = _folder(laptop)
    client.push()
    run = SimpleNamespace(url=url, db=db, laptop=laptop, short=short, folder=folder, ops=None, tmp_path=tmp_path,
                          tabs=[], ids={}, vaults={}, items={}, folders={folder: "F"}, grant=who)
    for name in ("dave", "carol", "bob"):
        run.ids[name], run.vaults[name] = _join(url, client, tmp_path, monkeypatch, name)
        _give(run, name, folder, "write" if name == "carol" or (name == "dave" and who != "a reader") else "read")
    run.members = {**run.vaults}
    run.items["x"] = laptop.create_entry(folder, "x", pw("v1"))
    client.push()
    for vault in (run.vaults["dave"], run.vaults["bob"], short):
        _sync(vault, url)
    run.forge_key = teamlog.current_key(_state(db), folder)
    run.x_then = dict(row(run, "x"))  # sealed with that key
    if who == "lowered":
        _give(run, "dave", folder, "read")
    elif who == "removed":
        revocation.revoke_member(laptop, client, run.ids["dave"])
        run.vaults.pop("dave")
    for vault in (laptop, *run.vaults.values(), short, laptop):
        _sync(vault, url)
    assert not teamlog.may_write(_state(db), folder, run.ids["dave"])
    return run


def forge_edit(run, value: str) -> None:
    """The server stores an edit of x that Dave signed under the key he held,
    one version above its copy (an honest server takes none of these)."""
    then, now = run.x_then, row(run, "x")
    key = bytes(run.laptop.dek_mgr.unlock_dek(run.forge_key))
    oid, version, blob = now["id"], now["version"] + 1, payload(then)
    n = int.from_bytes(blob[:4], "big")
    sealed = []
    for part, kind in ((blob[4:4 + n], BlobKind.ENTRY_META), (blob[4 + n:], BlobKind.ENTRY_DATA)):
        plain = bytes(open_sealed(part, key, oid, then["version"], kind, deleted=False)[0])
        sealed.append(encrypt(plaintext=plain.replace(b'"v1"', json.dumps(value).encode()), dek=key,
                              dek_id=ulid_to_bytes(run.forge_key), object_id=ulid_to_bytes(oid),
                              version=version, blob_kind=kind))
    forged = len(sealed[0]).to_bytes(4, "big") + sealed[0] + sealed[1]
    digest = hashlib.sha256(forged).hexdigest()
    message = key_vouchers.signed_message(oid, "entry", now["parent_ref"], None, 0, version, digest)
    signature = run.members["dave"].keypair.to_nacl_signing_key().sign(message).signature
    counter = run.db._storage["commit_counter"][0]
    now.update(payload=forged, payload_hash=digest, version=version, signature_user_id=run.ids["dave"],
               commit_seq=counter["next_seq"],
               client_signature=signature if isinstance(now["client_signature"], (bytes, bytearray)) else signature.hex())
    counter["next_seq"] += 1


def open_page(run, page: str) -> None:
    """A page of the admin's; "old tab" is one opened before what comes next."""
    run.tabs.append(WebTab(run.url, run.tmp_path / f"page{len(run.tabs)}.log"))
    assert run.tabs[-1].do("login", username="admin", password=PASSWORD)["error"] is None


def _give(run, name: str, where: str, level: str) -> None:
    revocation.grant_member(run.laptop, _client(run.laptop, run.url), run.ids[name], where, level,
                            confirm_fingerprint=lambda _fp: True)


def remove(run, client: str, name: str = "carol") -> None:
    """``client``: one of CLIENTS (a page is the one set_up opened)."""
    user_id = run.ids[name]
    if client == "short desktop":
        revocation.revoke_member(run.short, _client(run.short, run.url), user_id)
        _sync(run.short, run.url)
    else:
        try:
            removed = run.tabs[-1].do("revoke", user_id=user_id)
            assert removed["error"] is None, removed
        finally:
            close_tabs(run)
    member = _state(run.db).members.get(user_id)  # none: the short log never knew them ("joined")
    assert member is None or not member.active
    run.vaults.pop(name)


def close_tabs(run) -> None:
    for tab in run.tabs:
        with contextlib.suppress(Exception):
            tab.kill()
    run.tabs = []


def row(run, name: str) -> dict:
    item = run.items.get(name, name)
    return next(o for o in run.db._storage["vault_objects"] if o["id"] == item)


def payload(obj: dict) -> bytes:
    return base64.b64decode(obj["payload"]) if isinstance(obj["payload"], str) else bytes(obj["payload"])


def sealed_with(obj: dict) -> str:
    raw = payload(obj)
    if obj["object_type"] == "entry":
        raw = raw[4:4 + int.from_bytes(raw[:4], "big")]
    return bytes_to_ulid(parse_envelope(raw).dek_id)


def reads(vault, run) -> dict:
    """What a device shows for Dave's items: the password, None (no such live item), or why not."""
    out = {}
    for name, item in run.items.items():
        got = vault.db.fetchone("SELECT is_deleted FROM entries WHERE id = ?", (item,))
        if got is None or got["is_deleted"]:
            out[name] = None
            continue
        try:
            out[name] = vault.get_field_value(item, "password")
        except Exception as exc:  # noqa: BLE001 - the probe names it
            out[name] = f"{type(exc).__name__}: {exc}"[:120]
    return out


def on_server(run) -> dict:
    """item -> version, whose signature, which key, where."""
    team = _state(run.db)
    who = {uid: name for name, uid in run.ids.items()}
    out = {}
    for name in [*run.items, *(["Sub"] if getattr(run, "sub", None) else [])]:
        obj = row(run, run.sub if name == "Sub" else name)
        key = sealed_with(obj)
        found = team.dek_index.get(key)
        label = "no log key" if found is None else (
            f"{run.folders.get(found[0], '?')} {teamlog.key_generation(team, *found[:1], key)[0]}")
        out[name] = [f"v{obj['version']}", who.get(obj["signature_user_id"], "admin"), label,
                     run.folders.get(obj["parent_ref"], obj["parent_ref"]), "deleted" if obj["is_deleted"] else "live"]
    return out



def history(vault, run) -> dict:
    """The earlier passwords the device keeps for each item ('sezam history')."""
    from sezam.vault.trash import list_history, read_history

    out = {}
    for name, item in run.items.items():
        out[name] = []
        if vault.db.fetchone("SELECT 1 FROM entries WHERE id = ?", (item,)) is None:
            continue
        for version in list_history(vault, item):
            try:
                out[name] += [f["value"] for f in read_history(vault, item, version["id"]) if f["key"] == "password"]
            except Exception as exc:  # noqa: BLE001 - the probe names it
                out[name].append(f"{type(exc).__name__}: {exc}"[:80])
    return out


def settle(run, order=("laptop", "dave", "short", "bob"), rounds=3) -> list[str]:
    said = []
    for n in range(rounds):
        for name in order:
            vault = {"laptop": run.laptop, "short": run.short}.get(name) or run.vaults.get(name)
            if vault is None:
                continue
            try:
                _sync(vault, run.url)
            except Exception as exc:  # noqa: BLE001 - named, never hidden
                said.append(f"{n} {name}: {type(exc).__name__}: {exc}"[:300])
    return said


def fresh_device(run, name: str, user: str):
    vault = _vault(run.tmp_path / name, user)
    cli._server_connect_flow(run.url, vault, PASSWORD)
    _client(vault, run.url).pull()
    return vault
