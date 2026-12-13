// Review 11 R11-P2-2, the phone's column of the CORE_UNIFICATION table
// (tests/test_core_differential.py): each client function below is run on
// the cases the Python side writes (SEZAM_CORE_DIFF) and its answers, in the
// core's form, and the operations it asked the core are written back
// (SEZAM_CORE_DIFF_OUT). The Python side compares them with the core.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/ai_brake_service.dart';
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/crypto_service.dart';
import 'package:sezam_mobile/services/key_store.dart';
import 'package:sezam_mobile/services/password_forms.dart';
import 'package:sezam_mobile/services/sync_core.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/team_log.dart';
import 'package:sezam_mobile/services/team_log_client.dart';

const refused = '<refused>';

LocalTeamLog _local(Map c, [String genesisHash = '']) => LocalTeamLog([
  for (final b in c['bodies'] as List) {'body': b},
], TeamState()..genesisHash = genesisHash);

TeamState? _team(Map? core) => core == null
    ? null
    : (TeamState()
        ..org = core['org'] as String
        ..genesisHash = core['genesis_hash'] as String
        ..headSeq = core['head_seq'] as int
        ..headHash = core['head_hash'] as String
        ..rules = core['rules'] as int
        ..members.addAll({
          for (final e in (core['members'] as Map).entries)
            e.key as String: TeamMember(
              e.value['signing_pk'] as String,
              e.value['encryption_pk'] as String,
              e.value['role'] as String,
              e.value['active'] as bool,
            ),
        }));

final clients = <String, Object? Function(Map c)>{
  'key_rotation_message': (c) => bytesToHex(
    SyncService.keyRotationMessage(
      c['user_id'] as String,
      hexToBytes(c['old_signing_pk'] as String),
      hexToBytes(c['old_encryption_pk'] as String),
      hexToBytes(c['new_signing_pk'] as String),
      hexToBytes(c['new_encryption_pk'] as String),
    ),
  ),
  // The phone builds the rejoin message only.
  'reseed_message': (c) => bytesToHex(
    rejoinMessage(
      hexToBytes(c['challenge'] as String),
      c['user_id'] as String,
      c['username'] as String,
      hexToBytes(c['signing_pk'] as String),
      hexToBytes(c['encryption_pk'] as String),
      c['key_epoch'] as int,
    ),
  ),
  'ai_policy_message': (c) => bytesToHex(
    AiBrakeService.policyMessage(
      c['user_id'] as String,
      c['enabled'] as bool,
      c['epoch'] as int,
    ),
  ),
  'normalize_username': (c) => normalizeUsername(c['value'] as String),
  'padded_size': (c) => paddedSize(c['n'] as int),
  'password_forms': (c) => {
    'canonical': canonicalPassword(c['password'] as String),
    'forms': passwordForms(c['password'] as String),
  },
  'team_log_founder_lineage': (c) {
    final got = teamFounderLineage(_local(c));
    return {
      'founder_id': got.userId,
      'keys': [
        for (final k in got.keys) [k.$1, k.$2],
      ],
    };
  },
  'team_log_trusted': (c) => localTeamLogTrusted(
    _local(c, c['genesis_hash'] as String),
    c['confirmed_genesis'] as String?,
    c['user_id'] as String,
    c['signing_pk'] as String?,
    c['encryption_pk'] as String?,
  ),
  'key_voucher_posters': (c) => [
    for (final p in voucherPosters(
      c['signer_id'] as String,
      c['signer_key'] as String?,
      c['user_id'] as String,
      c['signing_pk'] as String?,
      _team(c['team'] as Map?),
      c['trusted'] as bool,
    ))
      [p.$1, p.$2],
  ],
  // R1 (plan WP10, review C11): whether a kept key may be used.
  'held_key_use': (c) => heldKeyUse(
    Map<String, Object?>.from(c['entry'] as Map),
    c['named'] == null ? null : Map<String, Object?>.from(c['named'] as Map),
    c['user'] as String,
  ),
  // The phone's rows (getAllObjects): SQLite ints, a commit_seq once confirmed.
  'not_served': (c) => notServedRows(
    [
      for (final h in c['held'] as List)
        {
          'id': h['id'],
          'object_type': h['object_type'],
          'queued': h['queued'] == true ? 1 : 0,
          'is_deleted': h['is_deleted'] == true ? 1 : 0,
          'commit_seq': h['confirmed'] == true ? 1 : null,
        },
    ],
    {for (final s in c['served'] as List) s as String},
  ).toList(),
  // Review 12 N3: held rows of an export, served rows confirmed (commit_seq).
  'lost_by_server': (c) => lostByServerRows(
    [
      for (final h in c['held'] as List)
        {
          'id': h['id'],
          'version': h['version'],
          'is_deleted': h['is_deleted'] == true ? 1 : 0,
          'own': h['own'],
          'payload_hash': h['hash'],
        },
    ],
    [
      for (final s in c['served'] as List)
        {
          'id': s['id'],
          'version': s['version'],
          'payload_hash': s['hash'],
          'commit_seq': 1,
        },
    ],
    (row) => row['own'] == true,
  ),
  // Review 12 recommendation 5: the pull's gate and cursor.
  'gate': (c) => pullGate(
    (c['checkpoint'] as Map)['seq'] as int,
    (c['checkpoint'] as Map)['anchor_token'],
    c['reply'] as Map,
    rollbackPending: c['rollback_pending'] as bool,
    recheck: c['recheck'] as bool,
    gone: (c['reply'] as Map)['gone'] == true,
  ),
  'next_cursor': (c) => nextCursorAfter(
    c['last_seq'] as int,
    c['max_commit_seq'] as int,
    c['gc_floor_seq'],
    c['head_commit_seq'],
  ),
};

// Proof the ratchet bites (SEZAM_CORE_DIFF_COPY=padded_size): a copy of the
// rule in place of the phone's function.
final copies = <String, Object? Function(Map c)>{
  'padded_size': (c) {
    var size = 32;
    while (size < (c['n'] as int)) {
      size *= 2;
    }
    return size;
  },
  // Review 12 recommendation 5: the core is still asked, its answer overridden.
  'gate': (c) {
    final asked = pullGate(
      (c['checkpoint'] as Map)['seq'] as int,
      (c['checkpoint'] as Map)['anchor_token'],
      c['reply'] as Map,
      rollbackPending: c['rollback_pending'] as bool,
      recheck: c['recheck'] as bool,
      gone: (c['reply'] as Map)['gone'] == true,
    );
    return c['recheck'] == true ? asked : 'apply';
  },
};

void main() {
  test('each client function answers, and asks', () {
    final input = Platform.environment['SEZAM_CORE_DIFF'];
    final output = Platform.environment['SEZAM_CORE_DIFF_OUT'];
    if (input == null || output == null) {
      markTestSkipped('run by tests/test_core_differential.py');
      return;
    }
    final copy = Platform.environment['SEZAM_CORE_DIFF_COPY'];
    if (copy != null) clients[copy] = copies[copy]!;
    final rows = (jsonDecode(File(input).readAsStringSync()) as Map)
        .cast<String, List>();
    final out = <String, Object?>{'clients': clients.keys.toList()};
    for (final row in rows.entries) {
      final client = clients[row.key];
      if (client == null) continue;
      out[row.key] = [
        for (final c in row.value.cast<Map>())
          () {
            final asked = <String>{};
            syncCoreAsked = asked.add;
            Object? answer;
            try {
              answer = client(c);
            } catch (_) {
              answer = refused;
            } finally {
              syncCoreAsked = null;
            }
            return {'answer': answer, 'asked': asked.toList()};
          }(),
      ];
    }
    File(output).writeAsStringSync(jsonEncode(out));
  });
}
