// Review 2 of d14-tl against a real server
// (tests/test_r13_phone_follow_server_after_restore.py): the phone of a
// member of a third account pulled the admin's hand-over to Dave; the server
// was restored from a backup without it, and the admin's other device handed
// the role to Bob on the restored log, for good. The phone refused the
// server's log: a lost change of another account "follows once its author
// makes that change again", which the author never does. On 9bf5bc4 it
// waited for good (x1): TeamLog.forkSplit took no given-up records and
// nothing named a way out. Now the refusal names "Nasledovať denník
// servera" (Settings) with the admins at the server's head; the author's
// fingerprint gives nothing up, Bob's (as his device shows it) follows.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/team_log.dart';
import 'package:sezam_mobile/services/team_log_client.dart';
import 'package:sezam_mobile/services/vault_service.dart';
import 'package:sezam_mobile/widgets/team_follow_server_dialog.dart';
import 'package:sezam_mobile/widgets/team_log_errors.dart';

import 'support/real_server_phone.dart';

void main() {
  final server = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];
  test(
    'the phone follows once its user gives up what the author never makes again',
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
        final db = DatabaseService();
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

        final plan = await sync.teamLogFollowServer();
        expect(plan, isNotNull);
        expect(plan!.admins, [(bob, bobFingerprint)]);
        expect(plan.giveUp, hasLength(1));

        // The author's fingerprint (no admin at the head) gives nothing up.
        await expectLater(
          sync.followServerTeamLog(cfg['author_fingerprint'] as String),
          throwsA(
            isA<StateError>().having(
              (e) => e.message,
              'message',
              contains("not the one of an admin at the server's head"),
            ),
          ),
        );
        expect(await db.getSetting(SyncService.teamLogGivenUpSetting), isNull);
        await expectLater(sync.sync(), throwsA(isA<SyncIntegrityException>()));

        final gone = await sync.followServerTeamLog(
          bobFingerprint.toUpperCase(),
        );
        expect(gone, plan.giveUp);
        await sync.sync();
        expect(vault.teamLog?.team.headSeq, 5);
        expect(TeamLog.isAdmin(vault.teamLog!.team, bob), isTrue);
        // Synced: the next pull follows the server's log as any other.
        await sync.sync();
        expect(await sync.teamLogFollowServer(), isNull);
        await auth.lock();
        await net.settle();
      }, () => net);
    },
    skip: server == null || dir == null,
    timeout: const Timeout(Duration(minutes: 5)),
  );

  testWidgets(
    'the dialog lists the admins at the head and asks for the fingerprint',
    (tester) async {
      final fingerprint = 'ab' * 32;
      await tester.pumpWidget(
        MaterialApp(
          home: TeamFollowServerDialog(
            plan: TeamLogFollowServer([('01BOB', fingerprint)], ['h']),
          ),
        ),
      );
      expect(find.textContaining(fingerprint), findsOneWidget);
      expect(find.textContaining('01BOB'), findsOneWidget);
      expect(
        find.byKey(const Key('team-follow-server-fingerprint')),
        findsOneWidget,
      );
      expect(
        find.byKey(const Key('team-follow-server-submit')),
        findsOneWidget,
      );
    },
  );
}
