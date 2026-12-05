// Review 11 R11-P2-1a, phone: whom the phone trusts the team log through is
// the core's answer (core/src/trust.rs) on the shared vectors
// (tests/vectors/team_log_trust.json). The phone holds no confirmed member
// fingerprints and refuses a log before asking, so those cases are the
// core's alone. Run by tests/test_r11_p2_1a_trust_in_core.py.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/team_log.dart';
import 'package:sezam_mobile/services/team_log_client.dart';

void main() {
  final vectors =
      jsonDecode(
            File('../tests/vectors/team_log_trust.json').readAsStringSync(),
          )
          as Map;

  LocalTeamLog local(Map c, [String genesisHash = '']) => LocalTeamLog([
    for (final b in c['bodies'] as List) {'body': b},
  ], TeamState()..genesisHash = genesisHash);

  test('the founder lineage is the core\'s', () {
    for (final c in (vectors['lineage'] as List).cast<Map>()) {
      final got = teamFounderLineage(local(c));
      final expect_ = c['expect'] as Map;
      expect(got.userId, expect_['founder_id'], reason: c['name'] as String);
      expect(
        [
          for (final k in got.keys) [k.$1, k.$2],
        ],
        expect_['keys'],
        reason: c['name'] as String,
      );
    }
  });

  test('the phone trusts the log as the core does', () {
    var asked = 0;
    for (final c in (vectors['trusted'] as List).cast<Map>()) {
      if ((c['confirmed_member_keys'] as Map).isNotEmpty ||
          c['refused'] == true) {
        continue;
      }
      asked++;
      expect(
        localTeamLogTrusted(
          local(c, c['genesis_hash'] as String),
          c['confirmed_genesis'] as String?,
          c['user_id'] as String,
          c['signing_pk'] as String?,
          c['encryption_pk'] as String?,
        ),
        c['expect'],
        reason: c['name'] as String,
      );
    }
    expect(asked, greaterThan(50));
  });
}
