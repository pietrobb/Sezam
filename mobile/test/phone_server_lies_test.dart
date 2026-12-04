// Review 10 section 7 point 4 (INV-3), the phone: the server lies in one
// field the register's mobile entries (server/app/unsigned_fields.py
// CLIENT_FIELDS) call a hint, while the phone signs in, pulls and pushes a
// write it queued. tests/test_r17_proc_phone_server_lies.py sets up the
// account, turns each lie on and off and runs this file with SEZAM_X3_* set;
// without them it is skipped.
//
// The phone may refuse, ask or end the session (an AuthResult error, a sync
// exception); it must not fail with a programming error (an Error: a
// TypeError, a null check, a range), hang, or leave an unhandled async error
// (the test zone fails on one). After each lie an honest sign-in opens the
// vault again, and at the end every queued write is on the server.

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/models/vault_models.dart';
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

void main() {
  final serverUrl = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];

  test(
    'a lie in a hint field does not break the phone',
    () async {
      final cfg =
          jsonDecode(File('$dir/config.json').readAsStringSync())
              as Map<String, dynamic>;
      final password = cfg['password'] as String;
      final username = cfg['username'] as String;
      final keys = (cfg['keys'] as List).cast<String>();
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
          password: password,
          username: username,
        );
        expect(c.outcome, ConnectOutcome.connected, reason: c.message);
        await net.settle();
        final outcomes = <String>[];

        for (var i = 0; i < keys.length; i++) {
          await vault.createEntry(
            parentRef: vault.rootNodeId!,
            name: 'lie $i',
            fields: [
              EntryField(key: 'password', value: 'queued $i', sensitive: true),
            ],
          );
          await auth.lock();
          await net.settle();
          await handshake(dir!, 'lie$i'); // the server lies from here
          var outcome = 'ok';
          try {
            final r = await auth.unlockWithPassword(
              password: password,
              username: username,
              serverUrl: serverUrl,
            );
            await net.settle();
            if (!r.success) {
              outcome = 'sign-in -> ${r.error}';
            } else if (!sync.isAuthenticated) {
              // Opened offline, no session: the app syncs only with one
              // (vault_screen.dart), so does this.
              outcome = 'opened offline';
            } else {
              final pulled = await sync.pull();
              final pushed = await sync.push();
              outcome =
                  'pull ${pulled.newObjects} new, ${pulled.equivocations.length} equivocations; '
                  'push ${pushed.errors.length} errors';
            }
          } on Error catch (e, stack) {
            fail('${keys[i]}: a programming error, not a refusal: $e\n$stack');
          } on Object catch (e) {
            outcome = 'refused: ${e.runtimeType}';
          }
          outcomes.add('${keys[i]}: $outcome');
          await auth.lock();
          await net.settle();
          await handshake(dir, 'honest$i'); // the server is honest again
          final again = await auth.unlockWithPassword(
            password: password,
            username: username,
            serverUrl: serverUrl,
          );
          expect(
            again.success,
            isTrue,
            reason:
                'after a lie in ${keys[i]} the honest sign-in: ${again.error}',
          );
          await net.settle();
          // A made-up rollback (a lower head, another anchor) asks for a
          // full resync (the register's outcome for those hints); the user
          // takes it, as the app's dialog offers, and the queued writes stay.
          if (sync.isAuthenticated) {
            try {
              await sync.pull();
            } on FullResyncRequiredException {
              outcomes.add('${keys[i]}: honest pull asks for a full resync');
              await sync.fullResync(confirmed: true);
            }
            await net.settle();
          }
        }

        final pulled = await sync.pull();
        expect(pulled.conflicts, isEmpty);
        final pushed = await sync.push();
        expect(pushed.errors, isEmpty);
        expect(pushed.conflicts, 0);
        await vault.reloadData();
        for (var i = 0; i < keys.length; i++) {
          expect(vault.allEntries.map((e) => e.name), contains('lie $i'));
        }
        File('$dir/outcomes.txt').writeAsStringSync(outcomes.join('\n'));
        await auth.lock();
        await net.settle();
      }, () => net);
    },
    skip: serverUrl == null || dir == null
        ? 'run by tests/test_r17_proc_phone_server_lies.py'
        : false,
    timeout: const Timeout(Duration(minutes: 30)),
  );
}
