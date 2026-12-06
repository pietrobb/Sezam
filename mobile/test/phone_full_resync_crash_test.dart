// R12-N7 (review 12 of d70aba5): the phone's full resync kept the copies it
// signed only in memory between the pull and the export's second write. A
// crash there lost for good what the restored server had lost.
// tests/test_r12_n7_phone_resync_crash.py starts the server, plays desktop A,
// restores the server between the steps and runs this file with SEZAM_X3_*
// set; without them the test is skipped.

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/models/vault_models.dart';
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/sync_core.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/unsent_changes.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

class _Killed implements Exception {}

void main() {
  final serverUrl = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];

  test(
    'a crash after the full resync pull keeps what the server lost',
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

        await handshake(dir!, 'backup');

        final servers = vault.allNodes.firstWhere((n) => n.name == 'Servers');
        final phone = await vault.createEntry(
          parentRef: servers.id,
          name: 'phone',
          fields: const [
            EntryField(key: 'password', value: 'p1', sensitive: true),
          ],
        );
        var result = await sync.sync();
        expect(result.push.errors, isEmpty);
        await net.settle();

        await handshake(dir, 'restored'); // lost 'phone'; A pushed past it

        await expectLater(
          sync.sync(),
          throwsA(isA<FullResyncRequiredException>()),
        );
        // The app is killed once the server's state is applied, before the
        // copies it lost are named (the core is asked which they are).
        syncCoreAsked = (op) {
          if (op == 'lost_by_server') throw _Killed();
        };
        try {
          await expectLater(
            sync.fullResync(confirmed: true),
            throwsA(isA<_Killed>()),
          );
        } finally {
          syncCoreAsked = null;
        }
        sync.forgetRunningSyncsForTesting();
        await vault.reloadData();
        expect(passwords(vault).containsKey('phone'), isFalse);

        // Started again: the next sync finishes the file.
        try {
          await sync.sync();
        } on FullResyncRequiredException {
          await sync.fullResync(confirmed: true);
        }
        final file = await sync.latestUnsentExport();
        expect(file, isNotNull, reason: "no file holds 'phone'");
        final bytes = await file!.readAsBytes();
        expect(jsonDecode(utf8.decode(bytes)) as Map, isNot(contains('held')));
        final objects = parseUnsentExport(bytes);
        expect(objects.map((o) => o['id']), contains(phone.id));

        await vault.reapplyUnsentChanges(
          objects,
          keys: parseUnsentExportKeys(bytes),
        );
        result = await sync.sync();
        expect(result.push.errors, isEmpty);
        expect(await sync.getDirtyObjectCount(), 0);
        expect(passwords(vault)['phone'], 'p1');
        await auth.lock();
        await net.settle();
      }, () => net);
    },
    skip: serverUrl == null || dir == null
        ? 'run by tests/test_r12_n7_phone_resync_crash.py'
        : false,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
