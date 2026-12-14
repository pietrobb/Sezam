// D2 on the phone (R1, review C11; review 1 of the package, N1): Bob changes
// the password on his desktop and his phone takes it over, locked
// (unlockWithPassword with the new and the previous password) or unlocked
// (adoptPasswordChangedElsewhere). Every kept row moves under the new KEK in
// the move's transaction; the old KEK opens none. Before, the locked
// takeover moved only when an own key row did not open: a phone without one
// kept its whole store under the old KEK (the old password opened it, the new
// one did not). tests/test_r13_phone_key_store.py::
// test_the_phone_takes_over_a_password_changed_elsewhere_with_its_kept_keys
// sets it up; without SEZAM_X3_* the test is skipped.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/key_store_rows.dart';
import 'support/real_server_phone.dart';

void main() {
  final serverUrl = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];

  test(
    'a password change taken over from another device moves every kept key',
    () async {
      final cfg =
          jsonDecode(File('$dir/config.json').readAsStringSync())
              as Map<String, dynamic>;
      final key = cfg['key'] as String;
      final locked = cfg['mode'] == 'locked';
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
        await vault.confirmTeamFounder(
          await vault.reviewTeamFounder(),
          cfg['fingerprint'] as String,
        );
        await sync.pull();
        await vault.reloadData();
        const expected = {'anchor-secret': 'must-stay-sealed'};
        expect(passwords(vault), expected, reason: 'through the envelope');
        Future<List<Map<String, Object?>>> kept() async =>
            (await DatabaseService().database).rawQuery(
              'SELECT * FROM key_store ORDER BY slot',
            );
        expect((await kept()).map((row) => row['id']), contains(key));
        final oldKek = Uint8List.fromList(vault.currentKek!);
        await auth.lock();
        await net.settle();

        // Bob's desktop changes the password.
        await handshake(dir!, 'changed');
        if (locked) {
          final r = await auth.unlockWithPassword(
            password: cfg['new_password'] as String,
            username: cfg['username'] as String,
            serverUrl: serverUrl,
            previousPassword: cfg['password'] as String,
          );
          expect(r.success, isTrue, reason: r.error);
        } else {
          var r = await auth.unlockOffline(password: cfg['password'] as String);
          expect(r.success, isTrue, reason: r.error);
          await net.settle();
          r = await auth.adoptPasswordChangedElsewhere(
            currentPassword: cfg['new_password'] as String,
          );
          expect(r.success, isTrue, reason: r.error);
        }
        await net.settle();
        final newKek = Uint8List.fromList(vault.currentKek!);
        expect(newKek, isNot(oldKek));
        Future<void> underNewKek(String when) async {
          final rows = await kept();
          expect(rows.map((row) => row['id']), contains(key));
          expect(rows.map((row) => row['id']).toSet(), hasLength(rows.length));
          for (final row in rows) {
            final id = row['id'];
            expect(openKeptRow(row, newKek), isNotNull, reason: '$when: $id');
            expect(openKeptRow(row, oldKek), isNull, reason: '$when: $id');
            expect(row['state'], 'held', reason: '$when: $id');
          }
        }

        await underNewKek('right after the takeover');
        await sync.sync();
        await vault.reloadData();
        expect(passwords(vault), expected, reason: 'after the takeover');
        await underNewKek('after a sync');

        // The server loses the envelope: Ops reads from the moved store.
        await handshake(dir, 'lost');
        await sync.fullResync(confirmed: true);
        await vault.reloadData();
        expect(passwords(vault), expected, reason: 'kept under the new KEK');
        expect(vault.keysFromKeyStore, contains(key));
        await auth.lock();
        await net.settle();
        final r = await auth.unlockOffline(password: cfg['password'] as String);
        expect(r.success, isFalse, reason: 'the old password unlocks');
      }, () => net);
    },
    skip: serverUrl == null || dir == null
        ? 'run by tests/test_r13_phone_key_store.py'
        : false,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
