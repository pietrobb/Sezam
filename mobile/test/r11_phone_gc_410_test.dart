// R11-P0-4 (review 11 of de4a8891), the phone: a 410 from tombstone GC is
// no rollback. A phone away longer than the server keeps tombstones got a
// 410, and the only way on was a full resync that set its unsent work
// aside. The pull now takes the server's state from 0, keeps the queue and
// sends it; what was deleted meanwhile goes.
// tests/test_r11_phone_gc_410.py sets it up and runs this file with
// SEZAM_X3_* set; without them the test is skipped.

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/models/vault_models.dart';
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

void main() {
  final serverUrl = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];

  test(
    'a 410 from GC keeps the unsent work and sends it',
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
        expect(vault.allEntries.map((e) => e.name), contains('gone'));

        await handshake(dir!, 'collected');
        final servers = vault.allNodes.firstWhere((n) => n.name == 'Servers');
        await vault.createEntry(
          parentRef: servers.id,
          name: 'offline',
          fields: [EntryField(key: 'password', value: 'o', sensitive: true)],
        );

        final result = await sync.sync();
        expect(result.push.errors, isEmpty);
        expect(
          await DatabaseService().getSetting(serverRollbackSetting),
          isNull,
        );
        expect(await sync.getDirtyObjectCount(), 0);
        await vault.reloadData();
        expect(vault.allEntries.map((e) => e.name), contains('gone'));
        // R12-N1: the unsigned list from 0 proves no delete; 'gone' stays and
        // is named, and goes once deleted here.
        final gone = vault.allEntries.firstWhere((e) => e.name == 'gone');
        expect(result.pull.notServed, [gone.id]);
        await vault.deleteEntry(gone.id);
        expect((await sync.sync()).push.errors, isEmpty);
        await vault.reloadData();
        final names = vault.allEntries.map((e) => e.name).toSet();
        expect(names, containsAll(['db01', 'later', 'offline']));
        expect(names, isNot(contains('gone')));
        // The next pull is a delta from the floor, not 410 again.
        expect((await sync.sync()).push.errors, isEmpty);
        await File('$dir/names.txt').writeAsString(names.join('\n'));
        await auth.lock();
        await net.settle();
      }, () => net);
    },
    skip: serverUrl == null || dir == null
        ? 'run by tests/test_r11_phone_gc_410.py'
        : false,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
