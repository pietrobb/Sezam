// Review f474fc4 R18-M2 (phone): an organisation an older server made, before
// its team log is founded. The phone kept the folders another account shared
// with this one out of view (S6.4) and said nothing; the admin was not told
// that the server takes nobody as the admin until the log exists. Both now
// get a notice with the way out (tests/test_r18_m2_phone_shared_before_log.py).
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

void main() {
  final server = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];
  test(
    'folders shared before the team log are explained, not just missing',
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
        final unlocked = await auth.unlockWithPassword(
          serverUrl: server!,
          username: cfg['username'] as String,
          password: cfg['password'] as String,
        );
        expect(unlocked.success, isTrue, reason: unlocked.error);
        await net.settle();
        await sync.sync();
        expect(vault.teamLog, isNull);
        final ops = cfg['ops'] as String;
        expect(vault.nodes.containsKey(ops), cfg['sees_ops'] as bool);
        final notice = vault.noTeamLogNotice;
        expect(
          notice.length,
          (cfg['notice'] as List).length,
          reason: '$notice',
        );
        for (var i = 0; i < notice.length; i++) {
          expect(notice[i], contains(cfg['notice'][i] as String));
          expect(notice[i], contains('Start Team Log'));
          expect(notice[i], contains('sezam team-log init'));
          expect(notice[i], isNot(contains('Pozvať')));
        }
        await auth.lock();
        await net.settle();
      }, () => net);
      net.close();
    },
    skip: server == null || dir == null,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
