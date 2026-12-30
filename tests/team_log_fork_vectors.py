"""Builds tests/vectors/team_log_fork.json — when a device follows a server
team log that forks from its own copy (review 18c300f R16-H1).

A server keeps every record a device signed, also one it refused and one the
device withdrew. On 18c300f a fork of the admin's own records was followed
whatever it held: the server served a hand-over the admin had sent and seen
refused (the admin had removed Bob since), and Bob was the admin; or an
identity rotation the admin had dropped, and the log named keys nobody held.

Every case says by hand what a device must answer (fork_refusal in each
client: src/sezam/teamlog.py, web/static/js/teamlog.js, mobile team_log.dart):

* a record of this account on the server's side that the device withdrew,
  a role change or a member added by this account there that was not lost
  here (also next to every lost change made again), or a key change
  of this account there that was not lost here and names keys the device
  does not hold: refused;
* a lost change of another account that is not on the server's side: refused
  (its device makes it again there; until then nothing this device saw is
  dropped);
* otherwise followed, with the seqs of this account's lost changes that are
  not on the server's side, for the device to make again, and the seqs of
  this account's lost records it withdraws (fork_abandoned, capability
  finding 505: a server that serves them again later is refused).

Run ``python -m tests.team_log_fork_vectors`` to write the file;
tests/test_r16_fork_following.py checks the builder still gives it byte for
byte. Never regenerate it to make a client pass.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from sezam import teamlog as tl
from tests.team_log_vectors import R1, W1, A, Actor, B, B2, C, D, E, F1, F2, K, Log

VECTORS_PATH = Path(__file__).parent / "vectors" / "team_log_fork.json"


def _base() -> Log:
    return Log().genesis().member(B).member(C)  # seq 0..2, the part both sides hold


def _from(log: Log) -> list[dict]:
    return log.records[3:]


def _other(log: Log) -> Log:
    # What another device of the admin made on the server's side meanwhile: a
    # new folder's key.
    return log.key(F2, 0, K[2], None)


def _handover(log: Log, to=B) -> Log:
    return log.add("member.role", A, {"user_id": to.uid, "role": "admin"}).add(
        "member.role", A, {"user_id": A.uid, "role": "member"})


def _rotate_again(log: Log, current: Actor, new: Actor) -> Log:
    """A's account moves on from the keys of ``current`` to those of ``new``."""
    proof = new.sk.sign(tl.new_key_message(log.state.head_hash, A.uid, new.spk, new.epk)).signature.hex()
    return log.add("member.keys", A, {
        "user_id": A.uid, "signing_pk": new.spk, "encryption_pk": new.epk, "new_key_sig": proof,
    }, signer=current)


def _hash(record: dict) -> str:
    return tl.record_hash(record)


def build_cases() -> list[dict]:
    cases = []

    def case(name, lost, theirs, *, user=A, held=A, withdrawn=(), refusal=None, missing=(), remade=(),
             abandoned=(), given_up=(), settled=None, kept=None):
        expect = {"refusal": refusal, "missing": list(missing)}
        if refusal is None:
            # R16-M5: each missing change as the device makes it again on the
            # server's head ([kind, data]), or the code it is refused with.
            expect["remade"] = remade if isinstance(remade, str) else [list(c) for c in remade]
            # Finding 505: the seqs of this account's lost records the device
            # withdraws as it follows (fork_abandoned).
            expect["abandoned"] = list(abandoned)
        cases.append({
            "name": name,
            "user_id": None if user is None else user.uid,
            "held_keys": None if held is None else [held.spk, held.epk],
            "withdrawn": list(withdrawn),
            **({"given_up": list(given_up)} if given_up else {}),
            **({"settled": settled} if settled is not None else {}),
            # Review 1 of int10-b, B1: of the missing changes, the ones the
            # device does make again after it left out what a removal took.
            **({"kept": list(kept)} if kept is not None else {}),
            "lost": lost,
            "theirs": theirs,
            "expect": expect,
        })

    def member_data(who: Actor) -> dict:
        return {"user_id": who.uid, "signing_pk": who.spk, "encryption_pk": who.epk, "role": "member"}

    key_f1 = ("folder.key", {"folder": F1, "gen": 0, "dek_id": K[1], "prev_dek_id": None})
    access_b = ("access.set", {"folder": F1, "user_id": B.uid, "level": "write"})

    removal = _from(_base().remove(B))
    handed = _from(_handover(_base()))
    # The reviewer's take-over: the admin sent a hand-over to Bob, the server
    # refused it and kept it; the admin removed Bob; the server served the
    # hand-over. The device withdrew what was refused: that is its proof.
    # Without it the hand-over is another device of the account's (a server
    # restored from a backup, review f474fc4 R18-H1): followed, the lost
    # removal goes out again and the log decides it.
    case("handover_of_another_device", removal, handed, missing=[3],
         remade=[("member.remove", {"user_id": B.uid})], abandoned=[3])
    case("withdrawn_record", removal, handed, withdrawn=[_hash(handed[0])],
         refusal="its record 3 is one this device withdrew")
    case("withdrawn_removal", _from(_base().key(F1, 0, K[1], None)), removal, withdrawn=[_hash(removal[0])],
         refusal="its record 3 is one this device withdrew")
    # The reviewer's lock-out: an identity rotation the admin dropped.
    rotated = _from(_base().rotate(A, E))
    case("rotation_to_keys_nobody_holds", removal, rotated,
         refusal="its record 3 names keys this device does not hold")
    case("rotation_to_the_keys_held", removal, rotated, held=E, missing=[3],
         remade=[("member.remove", {"user_id": B.uid})], abandoned=[3])
    case("rotation_that_was_lost", rotated, _from(_other(_base()).rotate(A, E)), held=E, abandoned=[3])
    case("handover_that_was_lost", handed, _from(_handover(_other(_base()))), abandoned=[3, 4])
    # R16-Z SM21: this device rotated twice (A -> E -> D); the server lost
    # the log, and a stale device of the account that took D over put it back
    # with one link A -> D. The rotation onto E lost here is moot.
    twice = _from(_rotate_again(_base().rotate(A, E), E, D))
    case("two_rotations_put_back_as_one_link", twice, _from(_base().rotate(A, D)), held=D, abandoned=[3, 4])
    # A readmit (member.remove + member.add, one append) the server serves
    # half of: Bob out for good. Neither half is made again whole.
    readmit = _from(_base().remove(B).member(B2))
    case("readmit_split_removal_kept", readmit, _from(_other(_base()).remove(B)),
         refusal="it holds one half of the readmit at record 3")
    case("readmit_neither_half", readmit, _from(_other(_base())), missing=[3, 4],
         remade=[("member.remove", {"user_id": B.uid}), ("member.add", member_data(B2))], abandoned=[3, 4])
    case("readmit_whole", readmit, _from(_other(_base()).remove(B).member(B2)), abandoned=[3, 4])
    # Goal #442: another device of this account put back a shorter copy.
    own = _from(_base().key(F1, 0, K[1], None).access(F1, B, "write"))
    shorter = _from(_other(_base()))
    case("own_fork_shorter", own, shorter, missing=[3, 4], remade=[key_f1, access_b], abandoned=[3, 4])
    case("own_fork_again", own, _from(_other(_base()).key(F1, 0, K[1], None).access(F1, B, "write")),
         abandoned=[3, 4])
    case("own_fork_partly_again", own, _from(_other(_base()).key(F1, 0, K[1], None)), missing=[4],
         remade=[access_b], abandoned=[3, 4])
    # R17-N8 (state machine seed 20261127): the access lost here went to a
    # member another device removed since; the removal took it, so nothing
    # is made again (made again, the log refused it as not_active for good).
    case("own_fork_access_of_a_member_removed_since", own,
         _from(_other(_base()).key(F1, 0, K[1], None).remove(B)), abandoned=[3, 4])
    # Capability finding 689: removed and added back there, the member looks
    # as if never removed; the fork is followed (R18-H1) but no lost access
    # goes out to the member again (a desktop's waiting one: the pull drops it).
    case("own_fork_access_of_a_member_removed_and_added_back_since", own,
         _from(_other(_base()).key(F1, 0, K[1], None).remove(B).member(B)), abandoned=[3, 4])
    # Review 1 of int10-b, B1: this device lost the removal too, after what it
    # gave the member. The removal stands there and is not made again, so the
    # grant went out alone: a member let in again there got the folder back.
    # What this device gave after its removal is made again.
    given = _base().key(F1, 0, K[1], None).access(F1, B, "write")
    there = _from(_other(_base()).key(F1, 0, K[1], None).remove(B).member(B))
    case("own_fork_access_a_lost_removal_took", _from(copy.deepcopy(given).remove(B)), there, missing=[4],
         remade=[access_b], abandoned=[3, 4, 5], kept=[])
    case("own_fork_access_a_lost_removal_took_let_in_again_here_too",
         _from(copy.deepcopy(given).remove(B).member(B)), there, missing=[4], remade=[access_b],
         abandoned=[3, 4, 5, 6], kept=[])
    access_b_read = ("access.set", {"folder": F1, "user_id": B.uid, "level": "read"})
    case("own_fork_access_given_after_the_lost_removal",
         _from(copy.deepcopy(given).remove(B).member(B).access(F1, B, "read")), there, missing=[4, 7],
         remade=[access_b, access_b_read], abandoned=[3, 4, 5, 6, 7], kept=[7])
    # The last lost removal counts: let in again between two, they stay out.
    case("own_fork_member_let_in_between_two_lost_removals",
         _from(_base().remove(B).key(F1, 0, K[1], None).member(B).remove(B)),
         _from(_other(_base()).key(F1, 0, K[1], None).remove(B)), missing=[5], remade=[("member.add", member_data(B))],
         abandoned=[3, 4, 5, 6], kept=[])
    # Not there: the removal is made again itself, after what it took (a
    # removal of somebody the log never named would leave no record).
    case("own_fork_member_added_and_removed_here_only",
         _from(_base().member(D).key(F1, 0, K[1], None).access(F1, D, "write").remove(D)), _from(_other(_base())),
         missing=[3, 4, 5, 6], remade=[("member.add", member_data(D)), key_f1, (
             "access.set", {"folder": F1, "user_id": D.uid, "level": "write"})], abandoned=[3, 4, 5, 6],
         kept=[3, 4, 5, 6])
    # A hand-over to them goes whole, this account's own step down with it;
    # one to a member nobody removed stays whole.
    handed_back = _from(_handover(_base()).add("member.role", B, {"user_id": A.uid, "role": "admin"})
                        .add("member.role", A, {"user_id": B.uid, "role": "member"})
                        .key(F1, 0, K[1], None).access(F1, A, "write").member(D).remove(B))
    case("own_fork_hand_over_a_lost_removal_took", handed_back, there, missing=[3, 4, 6, 8, 9],
         given_up=[_hash(handed_back[2])], remade=[
             ("member.role", {"user_id": B.uid, "role": "admin"}),
             ("member.role", {"user_id": A.uid, "role": "member"}),
             ("access.set", {"folder": F1, "user_id": A.uid, "level": "write"}),
             ("member.add", member_data(D)),
         ], abandoned=[3, 4, 6, 7, 8, 9, 10], kept=[8, 9])
    case("own_fork_hand_over_to_a_member_nobody_removed", handed, _from(_other(_base())), missing=[3, 4], remade=[
        ("member.role", {"user_id": B.uid, "role": "admin"}), ("member.role", {"user_id": A.uid, "role": "member"}),
    ], abandoned=[3, 4], kept=[3, 4])
    # Capability finding 505: the device followed the shorter copy, withdrew
    # its records 3 and 4, and set their changes aside (the server refused
    # them made again); a server that serves the originals again is refused.
    case("own_fork_original_returns_after_set_aside", shorter, own, withdrawn=[_hash(r) for r in own],
         refusal="its record 3 is one this device withdrew")
    # R16-M5: what a browser made itself (an org recovery key and its KEK
    # wrap) goes out again; a folder another device re-keyed meanwhile does not.
    recovery = _from(_base().recovery(A, R1).wrap(A, W1))
    case("own_fork_recovery_made_here", recovery, _from(_other(_base())), missing=[3, 4], remade=[
        ("org.recovery", {"recovery_pk": R1}),
        ("org.recovery.wrap", {"wrapped_kek": W1, "key_epoch": 0, "threshold": 2, "total_shares": 3}),
    ], abandoned=[3, 4])
    case("own_fork_folder_keyed_elsewhere", _from(_base().key(F1, 0, K[1], None)),
         _from(_base().key(F1, 0, K[3], None)), missing=[3], remade="folder_key_moved", abandoned=[3])
    # Review 18c300f capability finding 498: every lost change made again and
    # one more own record the server kept. A role change or member added is
    # another device of the account's unless this one withdrew it (R18-H1);
    # keys it does not hold are refused.
    def again() -> Log:
        return _other(_base()).key(F1, 0, K[1], None).access(F1, B, "write")
    case("own_fork_again_and_a_handover", own, _from(_handover(again())), abandoned=[3, 4])
    case("own_fork_again_and_a_member_added", own, _from(again().member(D)), abandoned=[3, 4])
    case("own_fork_again_and_a_withdrawn_member_added", own, _from(again().member(D)),
         withdrawn=[_hash(_from(again().member(D))[-1])], refusal="its record 6 is one this device withdrew")
    # Review f474fc4 R18-H1: the server restored from a backup; this device's
    # grant was lost there and another device of the account added a member
    # on the restored log. Followed; the grant goes out again.
    case("sibling_added_a_member_after_a_restore", _from(_base().key(F1, 0, K[1], None).access(F1, B, "write")),
         _from(_base().key(F1, 0, K[1], None).member(D)), missing=[4], remade=[access_b], abandoned=[3, 4])
    case("own_fork_again_and_a_rotation", own, _from(again().rotate(A, E)),
         refusal="its record 6 names keys this device does not hold")
    # A member's device (R16-H1, honest server): what it saw is on the
    # server's side once the admin's device made it again there.
    case("member_before_the_admin_made_it_again", own, _from(_other(_base())), user=B, held=B,
         refusal="record 3 this device saw is not on the server's side (it follows once its author makes that change again)")
    case("member_after_the_admin_made_it_again", own,
         _from(_other(_base()).key(F1, 0, K[1], None).access(F1, B, "write")), user=B, held=B)
    case("member_sees_another_accounts_role_change", own,
         _from(_handover(_base().key(F1, 0, K[1], None).access(F1, B, "write"), to=C)), user=B, held=B)
    # R12-TL3 (stateful-deep 47685226648, TeamLogMachine@78): two devices of
    # the admin each made the re-key a hand-over owed, on the same key; the
    # server lost one and a reseed put back the other. A member that saw the
    # lost one follows: by the same author, the folder moved off that key on
    # the server's side too. Off another key, or another folder: refused.
    rekeyed = _base().key(F1, 0, K[1], None)
    case("member_folder_moved_off_the_same_key_there", _from(copy.deepcopy(rekeyed).key(F1, 1, K[2], K[1])),
         _from(copy.deepcopy(rekeyed).key(F1, 1, K[3], K[1])), user=B, held=B)
    case("member_folder_moved_off_another_key_there", _from(copy.deepcopy(rekeyed).key(F1, 1, K[2], K[1])),
         _from(_base().key(F1, 0, K[3], None).key(F1, 1, K[4], K[3])), user=B, held=B, settled=True,
         refusal="record 4 this device saw is not on the server's side (it follows once its author makes that change again)")
    case("member_other_folder_moved_there", _from(copy.deepcopy(rekeyed).key(F1, 1, K[2], K[1])),
         _from(copy.deepcopy(rekeyed).key(F2, 0, K[3], None)), user=B, held=B, settled=True,
         refusal="record 4 this device saw is not on the server's side (it follows once its author makes that change again)")
    # R13 restore-fix ("settled": what a client answers, which names the core
    # the lost records nobody makes again; the core alone refuses them). The
    # admin of the device's own copy keyed the folder, or removed the member,
    # there, or the folder waits for no re-key there (above: another folder
    # moved, and F1's re-key has no reason in the log). Not settled: a removal,
    # an admin only that side names, another member, a re-key whose reason (a
    # removal, a hand-over) is there without it.
    waits = "record {} this device saw is not on the server's side (it follows once its author makes that change again)"
    granted = copy.deepcopy(rekeyed).access(F1, C, "write")
    case("member_two_rekeys_lost_one_made_there",
         _from(copy.deepcopy(rekeyed).key(F1, 1, K[2], K[1]).key(F1, 2, K[3], K[2])),
         _from(copy.deepcopy(rekeyed).key(F1, 1, K[4], K[1])), user=B, held=B, settled=True, refusal=waits.format(5))
    case("member_removal_lost_with_its_rekey_a_rekey_made_there",
         _from(copy.deepcopy(granted).remove(C).key(F1, 1, K[2], K[1])),
         _from(copy.deepcopy(granted).key(F1, 1, K[4], K[1])), user=B, held=B, settled=False, refusal=waits.format(5))
    case("member_folder_keyed_there_by_an_admin_only_that_side_names",
         _from(copy.deepcopy(rekeyed).key(F1, 1, K[2], K[1])),
         _from(_handover(copy.deepcopy(rekeyed), to=B).key(F1, 1, K[4], K[1], by=B)), user=C, held=C, settled=False,
         refusal=waits.format(4))
    case("member_rekey_lost_its_removal_there",
         _from(copy.deepcopy(granted).remove(C).key(F1, 1, K[2], K[1])),
         _from(copy.deepcopy(granted).remove(C).key(F2, 0, K[3], None)), user=B, held=B, settled=False,
         refusal=waits.format(6))
    handed_over = _handover(copy.deepcopy(rekeyed), to=B)
    case("member_rekey_lost_the_hand_over_it_answers_there",
         _from(copy.deepcopy(handed_over).key(F1, 1, K[2], K[1], by=B)),
         _from(copy.deepcopy(handed_over).key(F2, 0, K[3], None, by=B)), user=C, held=C, settled=False,
         refusal=waits.format(6))
    case("member_access_lost_of_a_member_removed_there", _from(copy.deepcopy(granted).access(F1, C, "read")),
         _from(copy.deepcopy(granted).remove(C)), user=B, held=B, settled=True, refusal=waits.format(5))
    case("member_access_lost_of_another_member_than_removed_there",
         _from(copy.deepcopy(granted).access(F1, B, "read")),
         _from(copy.deepcopy(granted).remove(C)), user=B, held=B, settled=False, refusal=waits.format(5))
    # R12 SA2@75: the lost re-key carried the admin's org recovery in its
    # append; that admin's device sends it again (its re-key is made there).
    # A lost recovery with no re-key of its admin there: refused.
    case("member_recovery_lost_with_a_rekey_made_there",
         _from(copy.deepcopy(rekeyed).key(F1, 1, K[2], K[1]).recovery(A, R1).wrap(A, W1)),
         _from(copy.deepcopy(rekeyed).key(F1, 1, K[3], K[1])), user=B, held=B)
    case("member_recovery_lost_without_a_rekey_there",
         _from(copy.deepcopy(rekeyed).recovery(A, R1).wrap(A, W1)),
         _from(copy.deepcopy(rekeyed).key(F2, 0, K[3], None)), user=B, held=B,
         refusal="record 4 this device saw is not on the server's side (it follows once its author makes that change again)")
    # d14-tl (TeamLogMachine, deep run on 8ae294a): the server restored from
    # a backup lost the admin's records Bob had pulled; another device of the
    # admin, which never saw them, handed the role on the restored log, to Bob
    # in the end. The admin makes nothing again there; Bob, the one who could
    # give the role back, follows without them. Any other device still waits:
    # the role with another member, back with the admin, or a lost record of
    # an author who handed nothing away (R16-H1).
    def handed_on(log: Log, via: Actor, to: Actor) -> Log:
        return _handover(log, to=via).add("member.role", via, {"user_id": to.uid, "role": "admin"}).add(
            "member.role", via, {"user_id": via.uid, "role": "member"})
    case("member_the_admin_handed_the_role_to_after_a_restore", own, _from(_handover(_base())),
         user=B, held=B, abandoned=[])
    case("member_the_role_was_handed_on_to_after_a_restore", own, _from(handed_on(_base(), C, B)),
         user=B, held=B, abandoned=[])
    case("member_another_member_has_the_role_after_a_restore", own, _from(_handover(_base(), to=C)),
         user=B, held=B,
         refusal="record 3 this device saw is not on the server's side (it follows once its author makes that change again)")
    case("member_the_role_went_back_to_the_author_after_a_restore", own, _from(handed_on(_base(), B, A)),
         user=B, held=B,
         refusal="record 3 this device saw is not on the server's side (it follows once its author makes that change again)")
    case("member_the_role_handed_to_lost_a_record_of_another_author",
         _from(_handover(_base(), to=C).rotate(C, E, author=C)), _from(_handover(_base(), to=C).add(
             "member.role", C, {"user_id": B.uid, "role": "admin"}).add(
             "member.role", C, {"user_id": C.uid, "role": "member"})),
         user=B, held=B,
         refusal="record 5 this device saw is not on the server's side (it follows once its author makes that change again)")
    # Review 1 of d14-tl: the log holds several admins at once. The last
    # record on the server's side that sets Bob's role or removes him
    # decides; a grant later taken back is no role at the head.
    def two_admins(log: Log) -> Log:
        return log.add("member.role", A, {"user_id": C.uid, "role": "admin"}).add(
            "member.role", A, {"user_id": B.uid, "role": "admin"}).add(
            "member.role", A, {"user_id": A.uid, "role": "member"})
    case("member_one_of_two_admins_the_role_was_handed_to_after_a_restore", own, _from(two_admins(_base())),
         user=B, held=B, abandoned=[])
    case("member_demoted_after_the_role_was_handed_to_it", own, _from(two_admins(_base()).add(
        "member.role", C, {"user_id": B.uid, "role": "member"})), user=B, held=B,
         refusal="record 3 this device saw is not on the server's side (it follows once its author makes that change again)")
    case("member_removed_after_the_role_was_handed_to_it", own, _from(two_admins(_base()).add(
        "member.role", C, {"user_id": B.uid, "role": "member"}).remove(B, by=C)), user=B, held=B,
         refusal="record 3 this device saw is not on the server's side (it follows once its author makes that change again)")
    # Review 2 of d14-tl: the rules let an admin remove another admin without
    # demoting it first; the removal alone decides (no admin at the head).
    case("member_removed_without_demotion_after_the_role_was_handed_to_it", own, _from(two_admins(_base()).remove(
        B, by=C)), user=B, held=B,
         refusal="record 3 this device saw is not on the server's side (it follows once its author makes that change again)")
    # Review 1 of d14-tl: what the device's user confirmed the author gave up
    # ('sezam team-log follow-server'): lost records of another account named
    # by hash. Only those; this account's own lost changes are made again.
    pulled = _from(_base().key(F1, 0, K[1], None).access(F1, C, "read"))
    kept = _from(_handover(_base()))
    case("member_lost_changes_their_author_gave_up", pulled, kept, user=C, held=C,
         given_up=sorted(_hash(r) for r in pulled), abandoned=[])
    case("member_lost_changes_one_given_up", pulled, kept, user=C, held=C, given_up=[_hash(pulled[0])],
         refusal="record 4 this device saw is not on the server's side (it follows once its author makes that change again)")
    case("own_lost_changes_named_given_up", own, shorter, given_up=[_hash(r) for r in own], missing=[3, 4],
         remade=[key_f1, access_b], abandoned=[3, 4])
    case("no_account", own, _from(_other(_base())), user=None, held=None,
         refusal="record 3 this device saw is not on the server's side (it follows once its author makes that change again)")
    return cases


def build_vectors() -> dict:
    return {
        "_comment": (
            "R16-H1 (review 18c300f): when a device follows a server team log that forks from its copy. "
            "Built by tests/team_log_fork_vectors.py, every answer written by hand; every client's "
            "fork_refusal must give them. Never regenerate it to make a client pass. 'prefix': records "
            "0..2, which both sides of every case hold."
        ),
        "prefix": _base().records,
        "cases": build_cases(),
    }


def dump(vectors: dict) -> str:
    return json.dumps(vectors, indent=1, ensure_ascii=True) + "\n"


if __name__ == "__main__":
    VECTORS_PATH.write_text(dump(build_vectors()), encoding="utf-8", newline="\n")
    print(VECTORS_PATH)
