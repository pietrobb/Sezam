// Review c02cc47 R17-L: opening Settings asks the phone whether it refuses
// the server's team log (teamLogRefusal), and the forget asked the same
// before it went on. Both ran the pull's sync of the log, which posts a
// restore of what the server lost, sends lost changes again and withdraws
// records: a look at Settings wrote to the team log. Now the judgment posts
// nothing; only a forget that goes on (no unsent changes in the way) runs the
// pull's own judgment, where a restore the server takes makes the log not lost.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/team_log.dart';
import 'package:sezam_mobile/services/team_log_client.dart';
import 'package:sezam_mobile/services/vault_service.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'support/real_server_phone.dart';

void main() {
  final vectors = jsonDecode(File('../tests/vectors/team_log_mismatch.json').readAsStringSync())
      as Map<String, dynamic>;
  final cases = [for (final c in vectors['cases'] as List) c as Map<String, dynamic>];
  final uid = 'U' * 26;
  late Directory appDir;
  late SyncService sync;
  late VaultService vault;
  Map<String, dynamic> served = const {};
  final writes = <String>[];
  final signIns = <String>[];
  final revoked = <String>{};

  List<Map<String, dynamic>> recordsOf(Object? list) =>
      [for (final r in (list as List? ?? const [])) Map<String, dynamic>.from(r as Map)];

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_r17_judge_');
    await setUpPhone(appDir.path);
    final client = MockClient((request) async {
      if (request.url.path == '/api/auth/challenge') {
        signIns.add('challenge');
        return http.Response(jsonEncode({'challenge': '00' * 40}), 200);
      }
      if (request.url.path == '/api/auth/verify') {
        signIns.add('verify');
        return http.Response(jsonEncode({'token': 'fresh', 'username': 'bob'}), 200);
      }
      if (request.method == 'GET' && request.url.path == '/api/team-log' &&
          revoked.contains(request.headers['Authorization'])) {
        return http.Response('{"detail": "token revoked"}', 401);
      }
      if (request.method == 'GET' && request.url.path == '/api/team-log') {
        final since = int.parse(request.url.queryParameters['since']!);
        return http.Response(jsonEncode({
          'head': served['head'],
          'records': [
            for (final r in recordsOf(served['records']))
              if ((jsonDecode(r['body'] as String) as Map)['seq'] as int > since) r,
          ],
        }), 200);
      }
      writes.add('${request.method} ${request.url.path}');
      return http.Response('{"detail": "refused"}', 409);
    });
    http.runWithClient(() {
      vault = VaultService();
      sync = SyncService()..configure('https://sezam.test');
      initPhoneCrypto();
    }, () => client);
    sync.setToken('jwt');
    await vault.unlock(
      kek: Uint8List(32),
      signingSecretKey: Uint8List(64),
      signingPublicKey: Uint8List(32),
      userId: uid,
    );
  });

  tearDownAll(() async {
    await DatabaseService().close();
    await appDir.delete(recursive: true);
  });

  test('settings judge the team log without a write to it', () async {
    final judged = <String>[];
    for (final c in cases) {
      final device = c['device'] as Map<String, dynamic>;
      served = c['server'] as Map<String, dynamic>;
      const storage = FlutterSecureStorage();
      await storage.delete(key: 'sezam_confirmed_team_genesis:$uid');
      await storage.delete(key: 'sezam_forgotten_team_genesis:$uid');
      final confirmed = device['confirmed_genesis'] as String?;
      if (confirmed != null) await confirmTeamGenesis(uid, confirmed);
      final held = device['records'] == null ? null : recordsOf(device['records']);
      vault.teamLog = held == null ? null : LocalTeamLog(held, TeamLog(vault.verifyEd25519).replay(held));
      try {
        await sync.teamLogRefusal();
      } catch (_) {
        // a judgment that fails is still no write
      }
      judged.add(c['name'] as String);
    }
    expect(judged, isNotEmpty);
    expect(writes, isEmpty);
  });

  // Review 9 Q5: a session token revoked elsewhere (a rotation) made every
  // judgment fail with 401; Settings offered nothing and the forget never
  // went on. It signs in again, as the sync does, and judges.
  test('a revoked session signs in again and the judgment is made', () async {
    final lost = cases.firstWhere((c) => (c['expect'] as Map?)?['forget'] == true,
        orElse: () => cases.first);
    final device = lost['device'] as Map<String, dynamic>;
    served = lost['server'] as Map<String, dynamic>;
    const storage = FlutterSecureStorage();
    await storage.delete(key: 'sezam_confirmed_team_genesis:$uid');
    await storage.delete(key: 'sezam_forgotten_team_genesis:$uid');
    final confirmed = device['confirmed_genesis'] as String?;
    if (confirmed != null) await confirmTeamGenesis(uid, confirmed);
    final held = device['records'] == null ? null : recordsOf(device['records']);
    vault.teamLog = held == null ? null : LocalTeamLog(held, TeamLog(vault.verifyEd25519).replay(held));
    (await SharedPreferences.getInstance()).setString(SyncService.usernamePrefKey, 'bob');
    sync.setToken('revoked');
    revoked.add('Bearer revoked');
    signIns.clear();
    Object? error;
    try {
      await sync.teamLogRefusal();
    } catch (e) {
      error = e;
    }
    expect(error, isNot(isA<SyncException>()), reason: '$error');
    expect(signIns, ['challenge', 'verify'], reason: '$error');
    expect(writes, isEmpty);
  });
}
