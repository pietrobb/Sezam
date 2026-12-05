"""Builds tests/vectors/team_log_trust.json (review 11 R11-P2-1a,
core/src/trust.rs): the founder's key lineage of a verified team log and
whether a device trusts that log - its pinned genesis, this account as the
founder under a key of the lineage, or a confirmed fingerprint of one; and
whose voucher lists count for a retired key's object (R11-P2-1b, the
desktop's sync_vouchers._vouched on d844253).

The logs are real (signed, replayed): a founder F who rotates, an admin B who
removes F and adds F again under another key or one of the lineage. The
expected answers are the desktop's rule on 0831eca
(team_log_state.founder_key_lineage/log_trusted) with the database taken
out. Run ``python -m tests.team_log_trust_vectors`` to write the file; never
regenerate it to make a client pass.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from nacl.signing import SigningKey

from sezam import teamlog

VECTORS_PATH = Path(__file__).parent / "vectors" / "team_log_trust.json"

F = "01JF000000000000000000000F"
B = "01JF000000000000000000000B"
ORG = "01JG0000000000000000000001"


def _sk(n: int) -> SigningKey:
    return SigningKey(bytes([n]) * 32)


def _pk(n: int) -> str:
    return _sk(n).verify_key.encode().hex()


def _enc(n: int) -> str:
    return _sk(n + 100).verify_key.encode().hex()


def _fingerprint(signing_pk: str, encryption_pk: str) -> str:
    return hashlib.sha256(bytes.fromhex(signing_pk) + bytes.fromhex(encryption_pk)).hexdigest()


class _Log:
    def __init__(self):
        self.state = teamlog.replay([])
        self.records: list[dict] = []

    def add(self, kind: str, author: str, data: dict, signer: int) -> "_Log":
        body = teamlog.next_body(self.state, kind, author, data)
        record = teamlog.sign_record(body, _sk(signer))
        self.state = teamlog.apply_record(self.state, record)
        self.records.append(record)
        return self

    def rotate(self, user: str, old: int, new: int) -> "_Log":
        data = {"user_id": user, "signing_pk": _pk(new), "encryption_pk": _enc(new)}
        data["new_key_sig"] = _sk(new).sign(teamlog.new_key_message(
            self.state.head_hash, user, data["signing_pk"], data["encryption_pk"])).signature.hex()
        return self.add("member.keys", user, data, old)

    def bodies(self) -> list[str]:
        return [r["body"] for r in self.records]


def _logs() -> dict[str, _Log]:
    genesis = _Log().add("genesis", F, {"org": ORG, "user_id": F, "signing_pk": _pk(1),
                                        "encryption_pk": _enc(1)}, 1)
    with_b = _Log()
    with_b.state, with_b.records = genesis.state, list(genesis.records)
    with_b.add("member.add", F, {"user_id": B, "signing_pk": _pk(2), "encryption_pk": _enc(2),
                                 "role": "admin"}, 1)
    rotated = _copy(with_b).rotate(F, 1, 3)
    removed = _copy(rotated).add("member.remove", B, {"user_id": F}, 2)
    foreign = _copy(removed).add("member.add", B, {"user_id": F, "signing_pk": _pk(4),
                                                    "encryption_pk": _enc(4), "role": "member"}, 2)
    foreign_rotated = _copy(foreign).rotate(F, 4, 5)
    relinked = _copy(_copy(removed)).add("member.add", B, {"user_id": F, "signing_pk": _pk(3),
                                                            "encryption_pk": _enc(3), "role": "member"}, 2)
    relinked_rotated = _copy(relinked).rotate(F, 3, 6)
    return {
        "genesis": genesis, "member_added": with_b, "founder_rotated": rotated,
        "founder_removed": removed, "readded_under_a_foreign_key": foreign,
        "foreign_key_rotated": foreign_rotated, "readded_under_its_own_key": relinked,
        "relinked_rotated": relinked_rotated,
    }


def _copy(log: _Log) -> _Log:
    out = _Log()
    out.state, out.records = log.state, list(log.records)
    return out


def _lineage(bodies: list[str]) -> tuple[str, list[list[str]]]:
    # team_log_state.founder_key_lineage on 0831eca, over bodies
    parsed = [json.loads(b) for b in bodies]
    genesis = parsed[0]["data"]
    founder = genesis["user_id"]
    known = [(genesis["signing_pk"], genesis["encryption_pk"])]
    linked = True
    for body in parsed:
        data = body["data"]
        if data.get("user_id") != founder:
            continue
        if body["type"] == "member.remove":
            linked = False
        elif body["type"] == "member.add":
            linked = (data["signing_pk"], data["encryption_pk"]) in known
        elif body["type"] == "member.keys" and linked:
            if (data["signing_pk"], data["encryption_pk"]) not in known:
                known.append((data["signing_pk"], data["encryption_pk"]))
    return founder, [list(k) for k in known]


def _trusted(bodies, genesis_hash, confirmed_genesis, user_id, signing_pk, encryption_pk,
             confirmed_member_keys, refused) -> bool:
    # team_log_state.log_trusted on 0831eca (a refused log: no state)
    if refused or not bodies:
        return False
    if confirmed_genesis is not None:
        return confirmed_genesis == genesis_hash
    founder, known = _lineage(bodies)
    if founder == user_id and [signing_pk, encryption_pk] in known:
        return True
    confirmed = confirmed_member_keys.get(founder)
    return any(confirmed == _fingerprint(s, e) for s, e in known)


def _posters(signer_id, signer_key, user_id, signing_pk, team, trusted) -> list[list[str]]:
    # sync_vouchers._vouched on d844253: whose lists a retired key's object
    # may be named in (R11-P2-1b); a poster without a key has none.
    out: list[list[str]] = []
    admins = []
    if trusted and team is not None:
        admins = [(uid, m["signing_pk"]) for uid, m in sorted(team["members"].items())
                  if m["active"] and m["role"] == "admin" and m["signing_pk"]]
    for poster, key in [(signer_id, signer_key), (user_id, signing_pk), *admins]:
        if key and [poster, key] not in out:
            out.append([poster, key])
    return out


def _poster_cases(logs: dict[str, _Log]) -> list[dict]:
    cases = []
    for name in ("genesis", "member_added", "founder_rotated", "founder_removed", "relinked_rotated"):
        team = logs[name].state.to_core()
        for ask, given in [
            ("signer_and_me", dict(signer_id=B, signer_key=_pk(2), user_id=F, signing_pk=_pk(3))),
            ("signer_is_me", dict(signer_id=F, signer_key=_pk(3), user_id=F, signing_pk=_pk(3))),
            ("signer_without_key", dict(signer_id=B, signer_key=None, user_id=F, signing_pk=_pk(1))),
            ("me_without_key", dict(signer_id=B, signer_key=_pk(2), user_id=F, signing_pk=None)),
            ("a_stranger_signs", dict(signer_id="01JF000000000000000000000X", signer_key=_pk(9),
                                      user_id=B, signing_pk=_pk(2))),
        ]:
            for trusted in (True, False):
                case = {"name": f"{name}__{ask}__{'trusted' if trusted else 'untrusted'}", **given,
                        "team": team, "trusted": trusted}
                case["expect"] = _posters(**{k: v for k, v in case.items() if k != "name"})
                cases.append(case)
        case = {"name": f"{name}__no_team", "signer_id": B, "signer_key": _pk(2), "user_id": F,
                "signing_pk": _pk(1), "team": None, "trusted": True}
        case["expect"] = _posters(**{k: v for k, v in case.items() if k != "name"})
        cases.append(case)
    return cases


def build_cases() -> dict:
    logs = _logs()
    lineage, trusted = [], []
    for name, log in logs.items():
        founder, keys = _lineage(log.bodies())
        lineage.append({"name": name, "bodies": log.bodies(),
                        "expect": {"founder_id": founder, "keys": keys}})
    other = "ff" * 32
    keys = {n: (_pk(n), _enc(n)) for n in range(1, 7)}
    for name, log in logs.items():
        genesis_hash = log.state.genesis_hash
        asks = [
            ("pinned", dict(confirmed_genesis=genesis_hash)),
            ("pinned_other", dict(confirmed_genesis=other, user_id=F, keys=keys[1])),
            ("refused", dict(confirmed_genesis=genesis_hash, refused=True)),
            ("member_without_pin", dict(user_id=B, keys=keys[2])),
            ("no_own_keys", dict(user_id=F, keys=(None, None))),
        ] + [(f"founder_key_{n}", dict(user_id=F, keys=keys[n])) for n in range(1, 7)] + [
            (f"confirmed_fingerprint_{n}", dict(user_id=B, keys=keys[2],
                                                confirmed_member_keys={F: _fingerprint(*keys[n])}))
            for n in (1, 3, 4, 5, 6)
        ] + [
            ("confirmed_fingerprint_of_another", dict(user_id=B, keys=keys[2],
                                                      confirmed_member_keys={B: _fingerprint(*keys[2])})),
        ]
        for ask, given in asks:
            spk, epk = given.get("keys", (None, None))
            case = {
                "name": f"{name}__{ask}", "bodies": log.bodies(), "genesis_hash": genesis_hash,
                "confirmed_genesis": given.get("confirmed_genesis"), "user_id": given.get("user_id", F),
                "signing_pk": spk, "encryption_pk": epk,
                "confirmed_member_keys": given.get("confirmed_member_keys", {}),
                "refused": given.get("refused", False),
            }
            case["expect"] = _trusted(**{k: v for k, v in case.items() if k not in ("name",)})
            trusted.append(case)
    return {"lineage": lineage, "trusted": trusted, "posters": _poster_cases(logs)}


def build_vectors() -> dict:
    return {
        "_comment": (
            "R11-P2-1a (review 11 of de4a8891, core/src/trust.rs): the founder's key lineage of a "
            "verified team log, whether a device trusts it and (R11-P2-1b) whose voucher lists count. Built by tests/team_log_trust_vectors.py "
            "from the desktop's rule on 0831eca over real signed logs. Never regenerate it to make a "
            "client pass."
        ),
        **build_cases(),
    }


def dump(vectors: dict) -> str:
    return json.dumps(vectors, indent=1, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    VECTORS_PATH.write_text(dump(build_vectors()), encoding="utf-8", newline="\n")
    v = build_vectors()
    print(VECTORS_PATH, len(v["lineage"]), len(v["trusted"]))
