// R11-P0-4 (review 11 of de4a8891), the phone: one reply is not a rollback.
// One unsigned pull reply with a lower head (or another check_token) set a
// lasting flag: every later sync asked for a full resync, one tap took the
// server's state and set the unsent work aside, and a push went out anyway.
// Now the core's gate asks for the head again, a reply that matches the
// checkpoint clears the flag, no push goes out while it stands, and the full
// resync needs the account password.
// tests/test_r11_phone_rollback_one_reply.py sets it up and runs this file
// with SEZAM_X3_* set; without them the test is skipped.

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/models/vault_models.dart';
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_recovery.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

void main() {
  final serverUrl = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];

  test(
    'one lying reply sets nothing; a restore needs the password',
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
        final password = cfg['password'] as String;

        final c = await auth.connectToServer(
          serverUrl: serverUrl!,
          password: password,
          username: cfg['username'] as String,
        );
        expect(c.outcome, ConnectOutcome.connected, reason: c.message);
        await net.settle();
        final servers = vault.allNodes.firstWhere((n) => n.name == 'Servers');
        Future<void> add(String name) async {
          await vault.createEntry(
            parentRef: servers.id,
            name: name,
            fields: [EntryField(key: 'password', value: name, sensitive: true)],
          );
        }

        await add('p1');
        expect((await sync.sync()).push.errors, isEmpty);
        await net.settle();
        await handshake(dir!, 'backup');

        // One reply lies (a lower head, then another token): asked again,
        // nothing is set and the unsent item goes out.
        for (final lie in <Map<String, Object?>>[
          {'head_commit_seq': 0},
          {'check_token': 'made-up'},
        ]) {
          await add('after $lie');
          net.patchGet = (path: '/api/sync', fields: lie);
          final result = await sync.sync();
          expect(net.patchGet, isNull, reason: 'the lie was served');
          expect(result.push.errors, isEmpty);
          expect(await DatabaseService().getSetting(serverRollbackSetting), isNull);
          expect(await sync.getDirtyObjectCount(), 0);
        }

        // Review 12 of d70aba5: one push answered 409 history_changed (as
        // unsigned) set the flag, which spares the gate its second question;
        // one more lying pull reply then asked for the full resync. The pull
        // decides now: nothing is set, and the item goes out next time.
        await add('after a 409');
        net
          ..refusePath = '/api/sync'
          ..refuseMethod = 'POST'
          ..refuseStatus = 409
          ..refuseBody =
              '{"detail":"history changed (test)","code":"history_changed"}';
        await expectLater(sync.sync(), throwsA(isA<SyncException>()));
        expect(net.refusePath, isNull, reason: 'the 409 was served');
        expect(
          await DatabaseService().getSetting(serverRollbackSetting),
          isNull,
        );
        net.patchGet = (path: '/api/sync', fields: {'head_commit_seq': 0});
        final after409 = await sync.sync();
        expect(net.patchGet, isNull, reason: 'the lie was served');
        expect(after409.push.errors, isEmpty);
        expect(
          await DatabaseService().getSetting(serverRollbackSetting),
          isNull,
        );
        expect(await sync.getDirtyObjectCount(), 0);
        net
          ..refuseMethod = null
          ..refuseStatus = 401
          ..refuseBody = '{"detail":"refused (test)"}';

        // As a push reply alone sets it: the pull that matches clears it and
        // the push goes out.
        await DatabaseService().setSetting(serverRollbackSetting, '1');
        await add('flag cleared');
        expect((await sync.sync()).push.errors, isEmpty);
        expect(await DatabaseService().getSetting(serverRollbackSetting), isNull);
        expect(await sync.getDirtyObjectCount(), 0);

        // A real restore, pushed past by the desktop: no push goes out and
        // the full resync needs the account password.
        await handshake(dir, 'restored');
        await add('never sent');
        await expectLater(
          sync.sync(),
          throwsA(isA<FullResyncRequiredException>()),
        );
        await expectLater(
          sync.push(),
          throwsA(isA<FullResyncRequiredException>()),
        );
        expect(await sync.getDirtyObjectCount(), greaterThan(0));
        final refused = <String>[];
        var ran = false;
        final wrong = await fullResyncConfirmedByPassword(
          askPassword: () async => 'not the password',
          passwordOk: auth.passwordOpensUnlockedVault,
          onRefused: refused.add,
          fullResync: () async {
            ran = true;
            return sync.fullResync(confirmed: true);
          },
        );
        expect(wrong, isNull);
        expect(ran, isFalse);
        expect(refused, hasLength(1));
        final taken = await fullResyncConfirmedByPassword(
          askPassword: () async => password,
          passwordOk: auth.passwordOpensUnlockedVault,
          fullResync: () => sync.fullResync(confirmed: true),
        );
        expect(taken, isNotNull);
        expect((await sync.sync()).push.errors, isEmpty);
        await File('$dir/names.txt').writeAsString(
          vault.allEntries.map((e) => e.name).join('\n'),
        );
        await auth.lock();
        await net.settle();
      }, () => net);
    },
    skip: serverUrl == null || dir == null
        ? 'run by tests/test_r11_phone_rollback_one_reply.py'
        : false,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
