// R11-P1-4 (review 11 of de4a8891), the phone: voucher lists that do not
// come lock nothing. After an identity rotation what the old key signed is
// applied only when a voucher list names it; a 503 on /key-vouchers (alone,
// or with the team log down too) threw out of the whole pull. The signer rule
// of the core (signer_outcomes) holds for lists as for keys: that signer's
// objects wait, this account's own are never a REJECT, and the copies this
// phone holds stay readable.
// tests/test_r11_phone_vouchers_down.py sets it up and runs this file with
// SEZAM_X3_* set; without them the test is skipped.

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

void main() {
  final serverUrl = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];

  test(
    'a 503 on the voucher lists keeps the vault open and its own tree read',
    () async {
      final cfg =
          jsonDecode(File('$dir/config.json').readAsStringSync())
              as Map<String, dynamic>;
      final vouchers = '/api/users/${cfg['user_id']}/key-vouchers';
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
        expect(net.paths, contains(vouchers));
        expect(vault.allEntries.map((e) => e.name), contains('db'));

        for (final down in [
          {vouchers},
          {vouchers, '/api/team-log'},
        ]) {
          net.downPaths
            ..clear()
            ..addAll(down);
          net.paths.clear();
          // A full resync judges every object again, the old key's too.
          await sync.fullResync(confirmed: true);
          expect(net.paths, contains(vouchers), reason: '$down');
          await vault.reloadData();
          expect(vault.isUnlocked, isTrue, reason: '$down');
          expect(
            vault.allEntries.map((e) => e.name),
            contains('db'),
            reason: '$down',
          );
          expect(
            vault.allNodes.map((n) => n.name),
            contains('Mine'),
            reason: '$down',
          );

          net.downPaths.clear();
          final again = await sync.sync();
          expect(again.push.errors, isEmpty, reason: '$down');
          await vault.reloadData();
          expect(
            vault.allEntries.map((e) => e.name),
            contains('db'),
            reason: '$down',
          );
          final held =
              await DatabaseService().getSetting(retiredKeyHeldSetting) ?? '{}';
          expect(jsonDecode(held), isEmpty, reason: '$down');
        }
        await auth.lock();
        await net.settle();
      }, () => net);
    },
    skip: serverUrl == null || dir == null
        ? 'run by tests/test_r11_phone_vouchers_down.py'
        : false,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
