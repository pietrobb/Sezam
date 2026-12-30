// R13 i17: a phone without the account's vault signs in while the server has
// lost the team log the account keys name (the real AuthService, SyncService
// and VaultService against the real server). Run by
// tests/test_r13_phone_sign_in_waits_for_the_log.py; skipped without it.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/team_log_client.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

void main() {
  final server = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];
  test(
    'a sign-in that ends without the account leaves the trust as it was',
    () async {
      final cfg =
          jsonDecode(File('$dir/config.json').readAsStringSync())
              as Map<String, dynamic>;
      final uid = cfg['user_id'] as String;
      final genesis = cfg['genesis'] as String;
      const storage = FlutterSecureStorage();
      await setUpPhone('$dir/app');
      final net = Net();
      await http.runWithClient(() async {
        final auth = AuthService();
        final sync = SyncService();
        final vault = VaultService();
        initPhoneCrypto();
        await vault.init();
        Future<ConnectResult> connect() => auth.connectToServer(
          serverUrl: server!,
          password: cfg['password'] as String,
          username: cfg['username'] as String,
        );
        Future<Map<String, String?>> trust() async => {
          for (final key in accountTrustKeys(uid))
            key: await storage.read(key: key),
        };
        final untouched = {for (final key in accountTrustKeys(uid)) key: null};

        // The wait is named only where the log is missing or another one: a
        // fork or a log going back is a lying server, nothing to wait for.
        for (final MapEntry(key: cause, value: lost)
            in teamLogMismatchForget.entries) {
          final told = teamLogSignInRefusal(TeamLogMismatch('x', cause));
          final waits = lost && cause != 'anchor_conflict';
          expect(told.contains('sezam pull'), waits, reason: cause);
          expect(told, isNot(contains('Zabudnúť')), reason: cause);
        }

        // Refused: told what to wait for, and nothing pinned.
        var c = await connect();
        expect(c.outcome, ConnectOutcome.error, reason: c.message);
        expect(c.message, contains('spusti "sezam pull"'));
        expect(c.message, isNot(contains('Zabudnúť')));
        expect(await trust(), untouched);
        expect(await auth.hasLocalVault(), isFalse);

        // Killed while the pull waits for its answer: the next start takes
        // the pin back with the rest of the join.
        net.hangPath = '/api/team-log';
        unawaited(connect());
        await net.hung.future;
        expect(await readConfirmedTeamGenesis(uid), genesis);
        sync.forgetRunningSyncsForTesting(); // a new process: no sync runs
        await auth.recoverInterruptedJoin(); // as the app starts
        await vault.init();
        expect(await trust(), untouched);

        // What the user confirmed before (an invitation, a QR code) stays,
        // whether it is the log the keys name or not. Another one is a named
        // refusal: the password was right.
        await confirmTeamGenesis(uid, genesis);
        c = await connect();
        expect(c.outcome, ConnectOutcome.error, reason: c.message);
        expect(await readConfirmedTeamGenesis(uid), genesis);
        await storage.delete(key: accountTrustKeys(uid).first);
        final other = 'f' * 64;
        await confirmTeamGenesis(uid, other);
        c = await connect();
        expect(c.outcome, ConnectOutcome.error, reason: c.message);
        expect(c.message, contains('heslo je spravne'));
        expect(await readConfirmedTeamGenesis(uid), other);
        await storage.delete(key: accountTrustKeys(uid).first);

        // Another account's phone is left as it is, its trust too.
        await handshake(dir!, 'log_back');
        c = await connect();
        expect(c.outcome, ConnectOutcome.connected, reason: c.message);
        expect(await readConfirmedTeamGenesis(uid), genesis);
        await net.settle();
        final bob = cfg['other_id'] as String;
        c = await auth.connectToServer(
          serverUrl: server!,
          password: cfg['other_password'] as String,
          username: cfg['other'] as String,
        );
        expect(c.outcome, ConnectOutcome.error, reason: c.message);
        expect(c.message, contains('trezor ineho uctu'));
        expect(await readConfirmedTeamGenesis(bob), isNull);
        expect(await readConfirmedTeamGenesis(uid), genesis);
        await auth.lock();
        await net.settle();
      }, () => net);
    },
    skip: server == null || dir == null
        ? 'run by tests/test_r13_phone_sign_in_waits_for_the_log.py'
        : false,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
