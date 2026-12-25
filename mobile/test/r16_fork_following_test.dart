// Review 18c300f R16-H1: a server keeps every record a device signed, also
// one it refused or one the device withdrew. On 18c300f a fork of this
// account's own records was followed whatever it held (a hand-over the admin
// had seen refused made Bob the admin; a dropped rotation named keys nobody
// holds), and a member's phone never followed a fork, also not once the
// admin's device had made the lost changes again: 'does not replay' for good.
//
// tests/vectors/team_log_fork.json says by hand what every client's
// forkRefusal answers; the phone gives the same answers, and its follower
// (syncTeamLog) takes them.

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto_pkg;
import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/team_log.dart';
import 'package:sezam_mobile/services/team_log_client.dart';
import 'package:sodium/sodium_sumo.dart';

import 'support/real_server_phone.dart' show hostLibsodium;

void main() {
  final vectors = jsonDecode(File('../tests/vectors/team_log_fork.json').readAsStringSync())
      as Map<String, dynamic>;
  List<Map<String, dynamic>> recordsOf(Object? list) =>
      [for (final r in list as List) Map<String, dynamic>.from(r as Map)];
  final prefix = recordsOf(vectors['prefix']);
  final cases = {
    for (final c in vectors['cases'] as List) (c as Map)['name'] as String: c as Map<String, dynamic>,
  };
  late TeamLog log;

  setUpAll(() async {
    final sodium = await SodiumSumoInit.init2(() => DynamicLibrary.open(hostLibsodium()));
    log = TeamLog((sig, msg, pk) =>
        sodium.crypto.sign.verifyDetached(message: msg, signature: sig, publicKey: pk));
  });

  test('the phone core gives every answer', () {
    final got = <String, List<Object?>>{};
    final want = <String, List<Object?>>{};
    for (final c in cases.values) {
      final held = c['held_keys'] as List?;
      final (refusal, missing) = TeamLog.forkRefusal(
        recordsOf(c['lost']),
        recordsOf(c['theirs']),
        c['user_id'] as String?,
        held?.cast<String>(),
        {for (final h in c['withdrawn'] as List) h as String},
        givenUp: {
          for (final h in (c['given_up'] as List?) ?? []) h as String,
        },
      );
      got[c['name'] as String] = [refusal, missing];
      final expect_ = c['expect'] as Map;
      want[c['name'] as String] = [expect_['refusal'], expect_['missing']];
    }
    expect(got, want);
  });

  // Capability finding 505: what a phone withdraws as it follows a fork.
  test('the phone core withdraws what a followed fork left behind', () {
    final got = <String, List<String>>{};
    final want = <String, List<String>>{};
    for (final c in cases.values) {
      final expect_ = c['expect'] as Map;
      if (!expect_.containsKey('abandoned')) continue;
      final lost = recordsOf(c['lost']);
      got[c['name'] as String] = TeamLog.forkAbandoned(lost, c['user_id'] as String?);
      want[c['name'] as String] = [
        for (final r in lost)
          if ((expect_['abandoned'] as List).contains(TeamLog.parseBody(r['body'], -1)['seq'])) TeamLog.recordHash(r),
      ];
    }
    expect(got, want);
  });

  Future<Object> follow(String name) async {
    final c = cases[name]!;
    final held = [...prefix, ...recordsOf(c['lost'])];
    final served = [...prefix, ...recordsOf(c['theirs'])];
    final state = log.replay(served);
    try {
      return (await syncTeamLog(
        log: log,
        head: {'genesis_hash': state.genesisHash, 'seq': state.headSeq, 'hash': state.headHash},
        local: LocalTeamLog(held, log.replay(held)),
        pin: null,
        ownUserId: c['user_id'] as String?,
        ownKeys: (c['held_keys'] as List?)?.cast<String>(),
        fetchPage: (since) async => served.skip(since + 1).take(2).toList(),
        withdraw: (hashes) async {},
      ))!;
    } on TeamLogMismatch catch (e) {
      return '$e';
    }
  }

  test("the admin's phone never follows a rotation to keys it does not hold", () async {
    expect(await follow('rotation_to_keys_nobody_holds'),
        contains('not followed: its record 3 names keys this device does not hold'));
    expect((await follow('handover_that_was_lost') as LocalTeamLog).team.headSeq, 5);
  });

  test("a member's phone follows once every change it saw is on the server's side", () async {
    expect(await follow('member_before_the_admin_made_it_again'),
        contains("record 3 this device saw is not on the server's side"));
    final followed = await follow('member_after_the_admin_made_it_again') as LocalTeamLog;
    expect(followed.records,
        [...prefix, ...recordsOf(cases['member_after_the_admin_made_it_again']!['theirs'])]);
  });

  // R13 restore-fix: the lost records nobody makes again, as the phone names
  // them to the core ("settled" in tests/team_log_fork_vectors.py).
  test("a member's phone goes on without what is settled on the server's side", () async {
    final got = <String, bool>{};
    final want = <String, bool>{};
    for (final c in cases.values.where((c) => c.containsKey('settled'))) {
      final name = c['name'] as String;
      want[name] = c['settled'] as bool;
      final answer = await follow(name);
      if (answer is String) expect(answer, contains((c['expect'] as Map)['refusal']));
      got[name] = answer is LocalTeamLog;
    }
    expect(got, want);
  });

  // Review 1 of int10-b, B1: what the phone makes again of its lost changes
  // ("kept" in tests/team_log_fork_vectors.py).
  test('the phone makes nothing again that its lost removal took', () {
    final got = <String, Object?>{};
    final want = <String, Object?>{};
    for (final c in cases.values.where((c) => c.containsKey('kept'))) {
      final name = c['name'] as String;
      want[name] = c['kept'];
      final removals = teamLogForkRemovals(
        [...prefix, ...recordsOf(c['lost'])],
        [...prefix, ...recordsOf(c['theirs'])],
        c['user_id'] as String?,
      );
      final missing = (c['expect'] as Map)['missing'] as List;
      got[name] = [
        for (final body in removals.remakes([
          for (final r in recordsOf(c['lost']))
            for (final body in [TeamLog.parseBody(r['body'], -1)])
              if (missing.contains(body['seq'])) body,
        ]))
          body['seq'],
      ];
    }
    expect(want, isNotEmpty);
    expect(got, want);
  });

  // Review 18c300f R16-M5: on 18c300f a phone waited for its own lost changes
  // for good ('differs' at every pull, the team part refused).
  test('the phone core makes every lost change again', () {
    final got = <String, Object?>{};
    final want = <String, Object?>{};
    for (final c in cases.values) {
      final expect_ = c['expect'] as Map;
      if (!expect_.containsKey('remade')) continue;
      want[c['name'] as String] = expect_['remade'];
      final served = log.replay([...prefix, ...recordsOf(c['theirs'])]);
      final missing = (expect_['missing'] as List).cast<int>();
      try {
        got[c['name'] as String] = [
          for (final r in recordsOf(c['lost']))
            for (final body in [TeamLog.parseBody(r['body'], -1)])
              if (missing.contains(body['seq']))
                for (final data in [
                  TeamLog.resolveChange(served, body['type'] as String, Map<String, dynamic>.from(body['data'] as Map))
                ])
                  if (data != null) [body['type'], data],
        ];
      } on TeamLogError catch (e) {
        got[c['name'] as String] = e.code;
      }
    }
    expect(jsonDecode(jsonEncode(got)), want);
  });

  final withdrawnByRemake = <String>{};
  Future<(Object, List<Map<String, dynamic>>, List<List<Object?>>)> remake(String name,
      {bool refuse = false}) async {
    withdrawnByRemake.clear();
    final c = cases[name]!;
    final sodium = await SodiumSumoInit.init2(() => DynamicLibrary.open(hostLibsodium()));
    final seed = crypto_pkg.sha256.convert(utf8.encode('sezam-team-log-vector:alice')).bytes;
    final alice = sodium.crypto.sign.seedKeyPair(SecureKey.fromList(sodium, Uint8List.fromList(seed)));
    final held = [...prefix, ...recordsOf(c['lost'])];
    final served = [...prefix, ...recordsOf(c['theirs'])];
    final state = log.replay(served);
    final posted = <Map<String, dynamic>>[];
    final setAside = <List<Object?>>[];
    final Object got;
    try {
      got = (await syncTeamLog(
        log: log,
        head: {'genesis_hash': state.genesisHash, 'seq': state.headSeq, 'hash': state.headHash},
        local: LocalTeamLog(held, log.replay(held)),
        pin: null,
        ownUserId: c['user_id'] as String?,
        ownKeys: (c['held_keys'] as List?)?.cast<String>(),
        fetchPage: (since) async => served.skip(since + 1).take(2).toList(),
        remake: TeamLogRemake(
          lostKeys: (_) async => {},
          sign: (body) => TeamLog.signRecord(
              body, (m) => sodium.crypto.sign.detached(message: m, secretKey: alice.secretKey)),
          append: (records) async {
            posted.addAll(records);
            return refuse ? RemakeOutcome.refused : RemakeOutcome.taken;
          },
          setAside: (changes, reason) async {
            for (final change in changes) {
              setAside.add([change['type'], reason]);
            }
          },
        ),
        withdraw: (hashes) async => withdrawnByRemake.addAll(hashes),
      ))!;
    } on TeamLogMismatch catch (e) {
      return ('$e' as Object, posted, setAside);
    }
    return (got, posted, setAside);
  }

  test('the phone makes the changes it lost again on the server head', () async {
    final c = cases['own_fork_recovery_made_here']!;
    final (got, posted, setAside) = await remake('own_fork_recovery_made_here');
    final served = prefix.length + recordsOf(c['theirs']).length;
    expect((got as LocalTeamLog).team.headSeq, served + 1);
    expect(got.records.skip(served).toList(), posted);
    expect(jsonDecode(jsonEncode([
      for (final r in posted)
        for (final b in [TeamLog.parseBody(r['body'], -1)]) [b['type'], b['data'], b['author']],
    ])), [for (final r in (c['expect'] as Map)['remade'] as List) [...r as List, c['user_id']]]);
    expect(setAside, isEmpty);
  });

  // Review f474fc4 R18-H1: on f474fc4 a phone refused a server restored from
  // a backup on which another device of its account went on ('adds a member
  // this device did not lose', went_back at every pull, no way out).
  test("the admin's phone follows another device of its account after a restore", () async {
    const name = 'sibling_added_a_member_after_a_restore';
    final c = cases[name]!;
    final (got, posted, setAside) = await remake(name);
    final served = prefix.length + recordsOf(c['theirs']).length;
    expect((got as LocalTeamLog).team.headSeq, served);
    expect(jsonDecode(jsonEncode([
      for (final r in posted)
        for (final b in [TeamLog.parseBody(r['body'], -1)]) [b['type'], b['data'], b['author']],
    ])), [for (final r in (c['expect'] as Map)['remade'] as List) [...r as List, c['user_id']]]);
    expect(setAside, isEmpty);
    final (handed, _, _) = await remake('handover_of_another_device');
    expect(handed, isA<LocalTeamLog>());
  });

  test('the phone sets aside what the log or the server no longer takes', () async {
    final (moved, movedPosted, movedAside) = await remake('own_fork_folder_keyed_elsewhere');
    expect((moved as LocalTeamLog).records.length, prefix.length + 1);
    expect(movedPosted, isEmpty);
    expect(movedAside.single[0], 'folder.key');
    expect(movedAside.single[1], contains('folder_key_moved'));
    final (refused, offered, refusedAside) = await remake('own_fork_shorter', refuse: true);
    expect((refused as LocalTeamLog).records.length, prefix.length + 1);
    expect(refusedAside, [
      ['folder.key', 'the server refused them'],
      ['access.set', 'the server refused them'],
    ]);
    // R16-H1 for what the phone now sends: a server that kept what it
    // refused serves it on top of the log, and the phone does not take it.
    final kept = [...refused.records, ...offered];
    final keptState = log.replay(kept);
    final Object served;
    try {
      served = (await syncTeamLog(
        log: log,
        head: {'genesis_hash': keptState.genesisHash, 'seq': keptState.headSeq, 'hash': keptState.headHash},
        local: refused,
        pin: null,
        ownUserId: cases['own_fork_shorter']!['user_id'] as String,
        fetchPage: (since) async => kept.skip(since + 1).take(2).toList(),
        withdrawn: {for (final r in offered) TeamLog.recordHash(r)},
      ))!;
      fail('followed $served');
    } on TeamLogMismatch catch (e) {
      expect('$e', contains('which this phone withdrew'));
    }
  });

  // Capability finding 505: on 787d083 a server serving again the records
  // the phone left behind (their changes set aside) was followed.
  test('the phone never follows back to records it left behind', () async {
    final (refused, _, _) = await remake('own_fork_shorter', refuse: true);
    final originals = recordsOf(cases['own_fork_shorter']!['lost']);
    expect(withdrawnByRemake, containsAll([for (final r in originals) TeamLog.recordHash(r)]));
    final back = [...prefix, ...originals];
    final backState = log.replay(back);
    try {
      final followed = await syncTeamLog(
        log: log,
        head: {'genesis_hash': backState.genesisHash, 'seq': backState.headSeq, 'hash': backState.headHash},
        local: refused as LocalTeamLog,
        pin: null,
        ownUserId: cases['own_fork_shorter']!['user_id'] as String,
        ownKeys: (cases['own_fork_shorter']!['held_keys'] as List).cast<String>(),
        fetchPage: (since) async => back.skip(since + 1).take(2).toList(),
        withdrawn: {...withdrawnByRemake},
        withdraw: (hashes) async {},
        // On 787d083 the phone made its record 3 again on the originals.
        remake: TeamLogRemake(
          lostKeys: (_) async => {},
          sign: (body) => TeamLog.signRecord(body, (m) => fail('signed $body')),
          append: (records) async => RemakeOutcome.taken,
          setAside: (changes, reason) async {},
        ),
      );
      fail('followed ${followed?.team.headSeq}');
    } on TeamLogMismatch catch (e) {
      expect('$e', contains('its record 3 is one this device withdrew'));
    }
  });
}
