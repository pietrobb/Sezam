// R11-P1-9 (review 11 of de4a8891): with other accounts and no team log the
// server takes nobody as the admin and answers code team_log_required. The
// phone showed the bare detail or 'admin only'; it now names the way out
// ('sezam team-log init' on the admin's desktop).

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/push_only_phone.dart';
import 'support/real_server_phone.dart';

void main() {
  late Directory appDir;
  late SyncService sync;

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_r11_log_required_');
    await setUpPhone(appDir.path);
    initPhoneCrypto();
    await VaultService().createVault('correct horse battery');
    await allArrived();
    final client = MockClient((request) async {
      if (request.url.path == '/api/sync') {
        final objects = (jsonDecode(request.body) as Map)['objects'] as List;
        return http.Response(
          jsonEncode({
            'accepted': [],
            'conflicts': [
              for (final o in objects)
                {
                  'id': o['id'],
                  'error': 'admin only',
                  'code': 'team_log_required',
                },
            ],
          }),
          200,
        );
      }
      return http.Response(
        jsonEncode({
          'detail': 'The organisation has no team log yet',
          'code': 'team_log_required',
        }),
        409,
      );
    });
    http.runWithClient(() {
      sync = SyncService()..configure('https://sezam.test');
    }, () => client);
    sync.setToken('jwt');
  });

  tearDownAll(() async {
    VaultService().lock();
    await DatabaseService().close();
    await appDir.delete(recursive: true);
  });

  test('a refused request names sezam team-log init', () async {
    await expectLater(
      sync.orgRecoveryStatus(),
      throwsA(
        isA<SyncException>().having(
          (e) => e.message,
          'message',
          contains("sezam team-log init"),
        ),
      ),
    );
  });

  test('a refused admin object waits for the log, and says how', () async {
    await DatabaseService().upsertObject(
      id: 'K' * 26,
      objectType: 'dek',
      payload: Uint8List(72),
      version: 1,
      payloadHash: '0' * 64,
      clientSignature: Uint8List(64),
      queued: true,
    );
    final result = await sync.push();
    expect(result.conflicts, 1);
    expect(result.errors.single, contains("sezam team-log init"));
  });
}
