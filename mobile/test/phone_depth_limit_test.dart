// Review 12 of d70aba5 (low): the phone created a folder or item with 64
// folders or more above it, which every other client refuses (core
// authority.rs MAX_DEPTH, R11-P1-1); the account's devices then held
// different trees. tests/test_r12_own_folders_past_the_depth_limit.py starts
// the server, plays the laptop and runs this file with SEZAM_X3_* set;
// without them the test is skipped.

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

void main() {
  final serverUrl = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];

  test(
    'the phone creates no folder or item the other devices refuse as too deep',
    () async {
      final cfg =
          jsonDecode(File('$dir/config.json').readAsStringSync())
              as Map<String, dynamic>;
      await setUpPhone('$dir/app');
      final net = Net();
      await http.runWithClient(() async {
        final auth = AuthService();
        final sync = SyncService();
        final vault = VaultService();
        initPhoneCrypto();
        await vault.init();

        final c = await auth.connectToServer(
          serverUrl: serverUrl!,
          password: cfg['password'] as String,
          username: cfg['username'] as String,
        );
        expect(c.outcome, ConnectOutcome.connected, reason: c.message);
        await net.settle();

        // Servers sits below the root: one folder above it.
        var deepest = vault.allNodes.firstWhere((n) => n.name == 'Servers').id;
        Object? folderRefused;
        for (var level = 0; level < 70; level++) {
          try {
            deepest = (await vault.createNode(name: 'L$level', parentRef: deepest)).id;
          } on StateError catch (e) {
            folderRefused = e;
            break;
          }
        }
        Object? itemRefused;
        try {
          await vault.createEntry(parentRef: deepest, name: 'too deep', fields: const []);
        } on StateError catch (e) {
          itemRefused = e;
        }
        final result = await sync.sync();
        expect(result.push.errors, isEmpty);
        await net.settle();

        await handshake(dir!, 'pushed'); // the laptop pulls and compares
        expect('$folderRefused', contains('Too deep'));
        expect('$itemRefused', contains('Too deep'));
        await auth.lock();
        await net.settle();
      }, () => net);
      net.close();
    },
    skip: serverUrl == null || dir == null,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
