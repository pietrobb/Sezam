// Review 2 of d14-tl against a real server
// (tests/test_r13_phone_follow_server_after_restore.py): the phone of a
// member of a third account refuses a server log that lacks the admin's
// hand-over to Dave a restore lost, after the admin's other device handed the
// role to Bob for good. The refusal names the way out the user can take
// ("Nasledovať denník servera" in Settings) with the admins at the server's
// head; on 9bf5bc4 it named only "it follows once its author makes that
// change again", which never comes (x1). r13_phone_follow_server_test.dart
// takes the way out.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';
import 'package:sezam_mobile/widgets/team_log_errors.dart';

import 'support/real_server_phone.dart';

void main() {
  final server = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];
  test(
    'the phone names the way out of a fork whose author never makes the change again',
    () async {
      final cfg =
          jsonDecode(File('$dir/config.json').readAsStringSync())
              as Map<String, dynamic>;
      final bob = cfg['bob'] as String;
      final bobFingerprint = cfg['bob_fingerprint'] as String;
      await setUpPhone('$dir/app');
      final net = Net();
      await http.runWithClient(() async {
        final auth = AuthService();
        final sync = SyncService();
        final vault = VaultService();
        initPhoneCrypto();
        await vault.init();
        final unlocked = await auth.unlockWithPassword(
          serverUrl: server!,
          username: cfg['username'] as String,
          password: cfg['password'] as String,
        );
        expect(unlocked.success, isTrue, reason: unlocked.error);
        await net.settle();
        await sync.sync();
        // The phone holds the admin's hand-over to Dave.
        expect(vault.teamLog?.team.headSeq, 5);
        await handshake(dir!, 'pulled');

        // The server was restored; the role went to Bob for good.
        Object? refused;
        try {
          await sync.sync();
        } catch (e) {
          refused = e;
        }
        expect(refused, isA<SyncIntegrityException>());
        final detail = (refused as SyncIntegrityException).teamLog!.detail;
        expect(
          detail,
          contains("record 4 this device saw is not on the server's side"),
        );
        expect(detail, contains('$bob ($bobFingerprint)'));
        expect(detail, contains("the one that admin's own device shows"));
        expect(detail, contains("'Nasledovať denník servera' in Settings"));
        expect(
          teamLogErrorText(refused),
          contains('Nasledovať denník servera'),
        );

        await auth.lock();
        await net.settle();
      }, () => net);
    },
    skip: server == null || dir == null,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
