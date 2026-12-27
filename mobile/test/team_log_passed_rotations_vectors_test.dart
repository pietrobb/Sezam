// I20: tests/vectors/team_log_passed_rotations.json, what this phone asks the
// core about a fork whose two sides took different identity rotations, and that
// its pull follows or refuses by it.

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/team_log.dart';
import 'package:sezam_mobile/services/team_log_client.dart';
import 'package:sodium/sodium_sumo.dart';

import 'support/real_server_phone.dart' show hostLibsodium;

void main() {
  final cases =
      (jsonDecode(
                File(
                  '../tests/vectors/team_log_passed_rotations.json',
                ).readAsStringSync(),
              )
              as Map)['cases']
          as List;
  List<Map<String, dynamic>> recordsOf(Object? list) => [
    for (final r in list as List) Map<String, dynamic>.from(r as Map),
  ];
  List<String>? keysOf(Object? list) => (list as List?)?.cast<String>();
  Set<String> hashesOf(Object? list) => {
    for (final h in list as List) h as String,
  };
  late TeamLog log;

  setUpAll(() async {
    final sodium = await SodiumSumoInit.init2(
      () => DynamicLibrary.open(hostLibsodium()),
    );
    log = TeamLog(
      (sig, msg, pk) => sodium.crypto.sign.verifyDetached(
        message: msg,
        signature: sig,
        publicKey: pk,
      ),
    );
  });

  test('the phone asks what the desktop asks', () {
    expect(cases.length, greaterThanOrEqualTo(30));
    for (final c in cases.cast<Map>()) {
      final local = recordsOf(c['local']);
      final served = recordsOf(c['served']);
      final asked = teamLogPassedRotations(
        local,
        served,
        log.replay(local),
        log.replay(served),
        c['user_id'] as String?,
        keysOf(c['held_keys']),
        hashesOf(c['withdrawn']),
      );
      expect(
        {
          'moot': asked.moot.toList()..sort(),
          'served': [for (final r in asked.served) TeamLog.recordHash(r)],
          'held_keys': asked.held,
          'withdrawn': asked.withdrawn.toList()..sort(),
        },
        c['expect'],
        reason: '${c['name']}',
      );
    }
  });

  test('its pull follows or refuses by it', () async {
    for (final c in cases.cast<Map>()) {
      final then = c['then'] as Map;
      final local = recordsOf(c['local']);
      final again = [
        for (final seq in then['missing'] as List? ?? const [])
          TeamLog.parseBody(local[seq as int]['body'], seq)['type'],
      ];
      // A phone keeps no unsent rotation: it follows once it signed in again.
      final links = again.contains('member.keys');
      if (again.isNotEmpty && !links) {
        continue; // made again with the account's keys: test/r16_fork_following_test.dart
      }
      final served = recordsOf(c['served']);
      final there = log.replay(served);
      final withdrawn = <String>{};
      Future<LocalTeamLog?> pull() => syncTeamLog(
        log: log,
        head: {
          'genesis_hash': there.genesisHash,
          'seq': there.headSeq,
          'hash': there.headHash,
        },
        local: LocalTeamLog(local, log.replay(local)),
        pin: null,
        ownUserId: c['user_id'] as String?,
        ownKeys: keysOf(c['held_keys']),
        fetchPage: (since) async => served.skip(since + 1).take(2).toList(),
        withdrawn: hashesOf(c['withdrawn']),
        withdraw: (hashes) async => withdrawn.addAll(hashes),
      );
      if (then['refusal'] == null && !links) {
        final followed = await pull();
        expect(followed!.team.headHash, there.headHash, reason: '${c['name']}');
      } else {
        await expectLater(
          pull(),
          throwsA(
            isA<TeamLogMismatch>().having(
              (e) => e.detail,
              'detail',
              contains(then['refusal'] as String? ?? ''),
            ),
          ),
          reason: '${c['name']}',
        );
        expect(withdrawn, isEmpty, reason: '${c['name']}');
      }
    }
  });
}
