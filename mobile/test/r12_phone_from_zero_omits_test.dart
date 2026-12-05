// R12-N1 (review 12 of d70aba5), the phone: a list from 0 that leaves out
// held objects drops nothing. A server answered 410 and then a list without
// some items and a folder; the phone deleted them (collectedRows), though the
// server still held them and the list is unsigned. They stay now and are
// named. tests/test_r12_n1_phone_from_zero_omits.py sets it up and runs this
// file with SEZAM_X3_* set; without them the test is skipped.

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
    'a 410 and a list without held objects drops nothing',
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
        Set<String> held() => {
          ...vault.allEntries.map((e) => e.name),
          ...vault.allNodes.map((n) => n.name),
        };
        final before = held();
        expect(before, containsAll(['a', 'b', 'c', 'Whole']));

        await handshake(dir!, 'lie');
        final lied = await sync.sync();
        await vault.reloadData();
        expect(held(), containsAll(before));
        expect(lied.pull.notServed, hasLength(3));
        expect(
          vault.allEntries.firstWhere((e) => e.name == 'b').fields.first.value,
          'b2',
        );

        await handshake(dir, 'honest');
        expect((await sync.sync()).push.errors, isEmpty);
        await vault.reloadData();
        expect(held(), containsAll(before));
        await File('$dir/names.txt').writeAsString(held().join('\n'));
        await auth.lock();
        await net.settle();
      }, () => net);
    },
    skip: serverUrl == null || dir == null
        ? 'run by tests/test_r12_n1_phone_from_zero_omits.py'
        : false,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
