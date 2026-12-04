// Capability runs 294/300: after a restore from before an identity rotation,
// a server that still calls the retired key current gets no write signed with
// it onto the phone. Run by tests/test_review9_retired_key_after_restore.py.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/team_log_client.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

void main() {
  final server = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];
  test(
    'a write signed by a key the team log retired waits, never lands on the '
    'phone, and the rest of the pull comes in',
    () async {
      final cfg =
          jsonDecode(File('$dir/config.json').readAsStringSync())
              as Map<String, dynamic>;
      await setUpPhone('$dir/app');
      final net = Net();
      await http.runWithClient(() async {
        initPhoneCrypto();
        final auth = AuthService();
        final vault = VaultService();
        await vault.init();
        await confirmTeamGenesis(
          cfg['user_id'] as String,
          cfg['genesis'] as String,
        );
        final c = await auth.connectToServer(
          serverUrl: server!,
          password: cfg['password'] as String,
          username: cfg['username'] as String,
        );
        await net.settle();
        // #517, as the desktop (f8e2297): the object waits, never applied;
        // the rest of the pull comes in.
        expect(c.outcome, ConnectOutcome.connected, reason: c.message);
        final forged = (cfg['forged'] as List).cast<String>().toSet();
        final db = DatabaseService();
        Future<void> heldNotApplied() async {
          final ids = {
            for (final row in await db.getAllObjects()) row['id'] as String,
          };
          expect(ids.intersection(forged), isEmpty);
          expect(ids, contains(cfg['after'] as String));
          final held =
              jsonDecode(await db.getSetting(retiredKeyHeldSetting) ?? '{}')
                  as Map;
          expect(held.keys, contains(cfg['written'] as String));
        }

        await heldNotApplied();
        final sync = SyncService();
        // A delta pull does not send it again: judged again, still held.
        final pulled = await sync.pull();
        expect(pulled.heldForRetiredKey, contains(cfg['written'] as String));
        await heldNotApplied();
        // A full resync holds what the server still serves.
        final resynced = await sync.fullResync(confirmed: true);
        expect(
          resynced.pull.heldForRetiredKey,
          contains(cfg['written'] as String),
        );
        await heldNotApplied();
        await net.settle();
      }, () => net);
    },
    skip: server == null || dir == null
        ? 'run by tests/test_review9_retired_key_after_restore.py'
        : false,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
