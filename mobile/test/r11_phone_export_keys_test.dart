// R11-P0-3 (review 11 of de4a8891): a full resync's file could not be read
// after the next sync. Bob's unsent item in Ops was sealed with the key of the
// admin's re-key, held through the admin's access envelope; the restored
// server lost both. The full resync kept the key for the unsent row, the next
// sync dropped it (no unsent row was left) and the file had no key in it. A
// password change between them left the kept key under the old KEK too.
// tests/test_r11_phone_export_keys.py sets it up and runs this file with
// SEZAM_X3_* set; without them the test is skipped.

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/unsent_changes.dart';
import 'package:sezam_mobile/services/vault_service.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

import 'support/real_server_phone.dart';

void main() {
  final serverUrl = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];

  test(
    "a full resync's file reads after the next sync and a password change",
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
        await vault.confirmTeamFounder(
          await vault.reviewTeamFounder(),
          cfg['fingerprint'] as String,
        );
        await sync.pull();
        await vault.reloadData();
        final ops = cfg['ops'] as String;
        final before = vault.allNodes.singleWhere((n) => n.id == ops).dekId;

        // The admin re-keys Ops (after the server's backup); the phone takes
        // the new key and saves an item with it, not sent.
        await handshake(dir!, 'rekeyed');
        await sync.pull();
        await vault.reloadData();
        final added = await vault.createEntry(
          parentRef: ops,
          name: 'member-offline',
          fields: const [],
        );
        final sealedWith = vault.allEntries
            .singleWhere((e) => e.id == added.id)
            .dekId;
        expect(sealedWith, isNot(before), reason: 'sealed with the new key');

        // The server goes back to the backup: the new key's row and Bob's
        // envelope are gone. The full resync takes the server's state.
        await handshake(dir, 'restored');
        await expectLater(
          sync.sync(),
          throwsA(isA<FullResyncRequiredException>()),
        );
        final resync = await sync.fullResync(confirmed: true);
        final path = resync.dirtyExportPath;
        expect(path, isNotNull);
        await vault.reloadData();
        expect(vault.allEntries.map((e) => e.id), isNot(contains(added.id)));

        // The next sync: no unsent row needs the kept key any more.
        final next = await sync.sync();
        expect(next.push.errors, isEmpty);
        // R12-N7 (review 12 of d70aba5): the user saved the file elsewhere
        // (unsent_changes_dialog), where a password change cannot re-wrap it.
        var imported = path!;
        if (cfg['saved_elsewhere'] == true) {
          imported = File(imported).copySync('$dir/saved-elsewhere.json').path;
        }
        if (cfg['password_change'] == true) {
          final changed = await auth.publishTeamAnchor(
            currentPassword: cfg['password'] as String,
            newPassword: cfg['new_password'] as String,
          );
          expect(changed.success, isTrue, reason: changed.error);
          await net.settle();
          await sync.sync();
        }

        // The file stands alone: a phone that kept no key for it (a reinstall
        // of the same account) reads it with the keys it carries.
        await DatabaseService().deleteSetting(VaultService.unsentKeysSetting);
        // Nor any key in its key store (R1, review C11): a reinstall starts
        // with an empty one, as a phone that came to version 11 after it.
        await DatabaseService().close();
        final file = await databaseFactory.openDatabase(
          await DatabaseService.vaultDbPath(),
        );
        await file.execute('DROP TABLE IF EXISTS key_store');
        await file.execute('DROP TABLE IF EXISTS key_store_rewrap');
        await file.setVersion(10);
        await file.close();
        // R12-KX2: the file in the app's folder needs no former KEK; only
        // the copy saved elsewhere, which a password change cannot re-wrap.
        if (cfg['saved_elsewhere'] != true) {
          await DatabaseService().deleteSetting(VaultService.formerKeksSetting);
        }
        await vault.reloadData();
        final bytes = await File(imported).readAsBytes();
        final result = await vault.reapplyUnsentChanges(
          parseUnsentExport(bytes),
          keys: parseUnsentExportKeys(bytes),
        );
        expect(result.notApplied, isEmpty, reason: 'imported $imported');
        expect(result.applied, 1);
        final sent = await sync.push();
        expect(sent.errors, isEmpty);
        expect(await DatabaseService().getDirtyObjects(), isEmpty);
        await sync.pull();
        await vault.reloadData();
        final shown = vault.allEntries.singleWhere((e) => e.id == added.id);
        expect(shown.name, 'member-offline');
        expect(shown.parentRef, ops);
        File('$dir/added.txt').writeAsStringSync(added.id);
        await auth.lock();
        await net.settle();
      }, () => net);
    },
    skip: serverUrl == null || dir == null
        ? 'run by tests/test_r11_phone_export_keys.py'
        : false,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
