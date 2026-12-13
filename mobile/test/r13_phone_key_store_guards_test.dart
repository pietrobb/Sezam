// R1 on the phone (plan 3.7 / WP10, review C11), review 1 of the package
// (B1): the guards of the phone's key store, against the real server.
// tests/test_r13_phone_key_store.py::test_the_phone_key_store_guards sets
// it up: Bob's phone opens Ops through the admin's envelope AND an own-KEK
// copy of the same key, and Dev only through an own-KEK copy of the admin's
// key (no envelope). Without SEZAM_X3_* the test is skipped.
//
// - A key a KEK row and the log's envelope both open is kept as 'envelope',
//   bound to the log's record: once the server loses both, it still reads.
// - Review C5a: an own-KEK copy of another author's key is kept unbound and
//   is inert under the log that names the other author.
// - Review 9 Q3: a contested key (the copies disagree) is not taken from the
//   store either.
// - INV-7: while the log is refused the store gives nothing, also an unbound
//   row whose mirror rows are gone (the refused log's key list cannot name
//   it when the copy is damaged).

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
  final serverUrl = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];

  test(
    'the store keeps a key both copies open bound, an own copy of another '
    "author's key inert, and gives nothing contested or under a refused log",
    () async {
      final cfg =
          jsonDecode(File('$dir/config.json').readAsStringSync())
              as Map<String, dynamic>;
      final key = cfg['key'] as String;
      final devKey = cfg['dev_key'] as String;
      final adminId = cfg['admin_id'] as String;
      const ops = {'anchor-secret': 'must-stay-sealed'};
      const dev = {'dev-secret': 'dev-pw'};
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
        expect(passwords(vault), {...ops, ...dev}, reason: 'from the mirror');

        Future<List<Map<String, Object?>>> kept(String id) async =>
            (await DatabaseService().database).rawQuery(
              'SELECT * FROM key_store WHERE id = ? ORDER BY slot',
              [id],
            );

        // Both the envelope and an own-KEK row open Ops: kept as the
        // envelope's, bound to the log's record (the admin's).
        final opsRow = (await kept(key)).single;
        expect(opsRow['source'], 'envelope');
        expect(opsRow['team_folder'], cfg['ops']);
        expect(opsRow['team_author'], adminId);
        // Review C5a: Dev opened only through an own-KEK copy of the admin's
        // key; kept unbound, never under the admin's record.
        final devRow = (await kept(devKey)).single;
        expect(devRow['source'], 'kek');
        expect(devRow['team_genesis'], isNull);
        expect(devRow['team_author'], isNull);

        // The server loses Bob's envelope and both own-KEK copies.
        await handshake(dir!, 'lost');
        await sync.fullResync(confirmed: true);
        await vault.reloadData();
        expect(
          passwords(vault),
          ops,
          reason:
              'Ops reads from the store (kept bound); Dev does not (an '
              "own-KEK copy does not carry the admin's record)",
        );
        expect(vault.keysFromKeyStore, {key});

        // Review 9 Q3: the own-KEK row holds another key than the envelope:
        // neither is trusted, and the store does not give the kept one.
        await handshake(dir, 'contested');
        await sync.fullResync(confirmed: true);
        await vault.reloadData();
        expect(passwords(vault), isEmpty, reason: 'Ops is contested');
        expect(vault.keysFromKeyStore, isEmpty);
        expect(await kept(key), [opsRow], reason: 'nothing contested is kept');
        await handshake(dir, 'uncontested');
        await sync.fullResync(confirmed: true);
        await vault.reloadData();
        expect(passwords(vault), ops);

        // INV-7: the server loses Dev's key row too, then the cached copy of
        // the log is damaged: the log is refused, and the store gives
        // nothing. Dev's row is unbound and no mirror row names it any more.
        await handshake(dir, 'dev_gone');
        await sync.fullResync(confirmed: true);
        await vault.reloadData();
        expect(
          (await DatabaseService().getAllObjects()).where(
            (row) => row['id'] == devKey,
          ),
          isEmpty,
        );
        expect(passwords(vault), ops);
        await auth.lock();
        await net.settle();
        await DatabaseService().setSetting(teamLogRecordsSetting, '{');
        // The copy cannot come again meanwhile (the background sync after
        // the unlock would fetch it).
        net.downPaths.add('/api/team-log');
        final r = await auth.unlockOffline(password: cfg['password'] as String);
        expect(r.success, isTrue, reason: r.error);
        await net.settle();
        expect(vault.teamLogRefusal?.cause, 'local_damaged');
        expect(vault.keysFromKeyStore, isEmpty, reason: 'a refused log');
        expect(passwords(vault), isEmpty);
        expect(await kept(devKey), [devRow], reason: 'nothing is dropped');
        // The way out: the next sync fetches the copy again.
        net.downPaths.clear();
        await sync.sync();
        await vault.reloadData();
        expect(vault.teamLogRefusal, isNull);
        expect(passwords(vault), ops);
        await auth.lock();
        await net.settle();
      }, () => net);
    },
    skip: serverUrl == null || dir == null
        ? 'run by tests/test_r13_phone_key_store.py'
        : false,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
