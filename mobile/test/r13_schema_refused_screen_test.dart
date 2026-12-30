// Review 13 (06c2adf) item 2: a vault database of an older Sezam read
// "Wrong password" (or its raw message) under the password field on the
// phone; the user retried a correct password. The unlock now says the
// database was refused, and the lock screen opens a page of its own for it.
// The desktop side: tests/test_r13_gui_schema_refused.py.

import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/screens/vault_schema_refused_screen.dart';
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

import 'support/real_server_phone.dart';

const password = 'phone-only-Pw-1234';

void main() {
  late Directory appDir;

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_r13_schema_');
    await setUpPhone(appDir.path);
  });

  tearDownAll(() async {
    await DatabaseService().close();
    await appDir.delete(recursive: true);
  });

  test(
    'an older vault database is refused as such, not as a wrong password',
    () async {
      final auth = AuthService();
      initPhoneCrypto();
      await VaultService().init();
      final created = await auth.createNewVault(password: password);
      expect(created.success, isTrue, reason: created.error);
      await auth.lock();
      await DatabaseService().close();
      final path = await DatabaseService.vaultDbPath();
      final raw = await databaseFactory.openDatabase(path);
      await raw.setVersion(9);
      await raw.close();

      final refused = await auth.unlockOffline(password: password);
      expect(refused.success, isFalse);
      expect(refused.schemaRefused, isTrue, reason: refused.error);
      expect(refused.error, contains('older Sezam'));
      // The database is refused before the password is looked at: a wrong one
      // gives the same page, never "Wrong password" for a refused vault.
      expect(
        (await auth.unlockOffline(password: '$password-x')).schemaRefused,
        isTrue,
      );
    },
  );

  testWidgets('the refusal page says what to do and offers no password', (
    tester,
  ) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: VaultSchemaRefusedScreen(
          refusal:
              'This vault was made by an older Sezam (database version 9; '
              'this app opens only 10). Create the vault again; nothing was changed.',
        ),
      ),
    );
    expect(find.textContaining('not a wrong password'), findsOneWidget);
    expect(find.textContaining('Upgrading Sezam'), findsOneWidget);
    expect(find.textContaining('Do not delete the app'), findsOneWidget);
    expect(find.byType(TextField), findsNothing);
  });
}
