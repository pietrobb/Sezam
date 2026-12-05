// R11-P1-3 (review 11 of de4a8891), the phone: importing a file of unsent
// changes took parent_ref and write_policy from the file. Neither is in the
// payload's AAD and the rows' client_signature was never checked, so an
// edited file moved an item to another folder (sealed again with that
// folder's key) or made it 'shared'. Now a row comes back only when this
// account's key signed it (all signed fields), and the policy is never the
// file's.
// tests/test_r11_phone_import_signed.py sets it up and runs this file with
// SEZAM_X3_* set; without them the test is skipped.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/models/vault_models.dart';
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/crypto_service.dart' show bytesToHex;
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/unsent_changes.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

void main() {
  final serverUrl = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];

  test(
    'an edited parent_ref is refused and the policy is never the file\'s',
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
        final servers = vault.allNodes.firstWhere((n) => n.name == 'Servers');
        final other = vault.allNodes.firstWhere((n) => n.name == 'Other');
        final moved = await vault.createEntry(
          parentRef: servers.id,
          name: 'moved',
          fields: [EntryField(key: 'k', value: 'v')],
        );
        final shared = await vault.createEntry(
          parentRef: servers.id,
          name: 'shared',
          fields: [EntryField(key: 'k', value: 'v')],
        );

        // The file as the phone saves it, then edited.
        final file = [
          for (final row in await DatabaseService().getDirtyObjects())
            {
              ...row,
              'payload': base64Encode(row['payload'] as Uint8List),
              'client_signature': bytesToHex(
                row['client_signature'] as Uint8List,
              ),
              if (row['id'] == moved.id) 'parent_ref': other.id,
              if (row['id'] == shared.id) 'write_policy': 'shared',
            },
        ];
        final keys = await vault.keysForExport(
          await DatabaseService().getDirtyObjects(),
        );
        await sync.fullResync(confirmed: true);
        await vault.reloadData();
        expect(vault.allEntries.map((e) => e.name), isNot(contains('moved')));

        final bytes = encodeUnsentExport(file, keys: keys);
        final result = await vault.reapplyUnsentChanges(
          parseUnsentExport(bytes),
          keys: parseUnsentExportKeys(bytes),
        );
        expect(
          result.notApplied.where((n) => n.contains(moved.id)),
          hasLength(1),
          reason: '${result.notApplied}',
        );
        await vault.reloadData();
        expect(vault.allEntries.map((e) => e.name), isNot(contains('moved')));
        final again = vault.allEntries.singleWhere((e) => e.name == 'shared');
        expect(again.parentRef, servers.id);
        final row = (await DatabaseService().getDirtyObjects()).singleWhere(
          (r) => r['id'] == again.id,
        );
        expect(row['write_policy'], 'owner_only');
        await auth.lock();
        await net.settle();
      }, () => net);
    },
    skip: serverUrl == null || dir == null
        ? 'run by tests/test_r11_phone_import_signed.py'
        : false,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
