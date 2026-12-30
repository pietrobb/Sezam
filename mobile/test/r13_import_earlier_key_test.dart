// Review 13 of 06c2adf (4), the phone: a file of unsent changes saved before
// the account rotated its identity imported nothing, because each row was
// checked only against today's signing key (vault_service.dart:2189). An
// earlier key of this account (the verified key ring, or the trusted team
// log) now counts; a key the account never had still verifies nothing. What
// comes back is written again, so it is signed with today's key.

import 'dart:convert';
import 'dart:io';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/models/vault_models.dart';
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/crypto_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/unsent_changes.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

void main() {
  late Directory appDir;
  final secure = <String, String>{};

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_r13_earlier_key_');
    await setUpPhone(appDir.path);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel('plugins.it_nomads.com/flutter_secure_storage'),
          (call) async {
            final args = (call.arguments as Map?) ?? {};
            final key = args['key'] as String?;
            switch (call.method) {
              case 'read':
                return secure[key];
              case 'write':
                secure[key!] = args['value'] as String;
                return null;
              case 'delete':
                secure.remove(key);
                return null;
              case 'containsKey':
                return secure.containsKey(key);
              case 'readAll':
                return Map<String, String>.from(secure);
              case 'deleteAll':
                secure.clear();
                return null;
            }
            return null;
          },
        );
  });

  tearDownAll(() async {
    await DatabaseService().close();
    await appDir.delete(recursive: true);
  });

  test(
    'a file signed by an earlier key of this account is imported',
    () async {
      final auth = AuthService();
      final vault = VaultService();
      final db = DatabaseService();
      initPhoneCrypto();
      final crypto = CryptoService();
      await vault.init();
      final r = await auth.createNewVault(password: 'pw-r13-earlier');
      expect(r.success, isTrue, reason: r.error);

      final earlierPk = Uint8List.fromList(vault.signingPublicKey!);
      final entry = await vault.createEntry(
        parentRef: vault.rootNodeId!,
        name: 'before rotation',
        fields: [EntryField(key: 'password', value: 'kept', sensitive: true)],
      );
      final dirty = await db.getDirtyObjects();
      final bytes = encodeUnsentExport([
        for (final row in dirty)
          {
            ...row,
            'payload': base64Encode(row['payload'] as Uint8List),
            'client_signature': bytesToHex(
              row['client_signature'] as Uint8List,
            ),
          },
      ], keys: await vault.keysForExport(dirty));

      // The entry is gone here, and the account signs with a new key now.
      await vault.deleteEntry(entry.id);
      final rotated = crypto.generateSigningKeypair();
      vault.localDeksMovedTo(Uint8List.fromList(vault.currentKek!), rotated.sk);
      final stranger = crypto.generateSigningKeypair();

      Future<UnsentReapplyResult> import(List<Uint8List> ring) =>
          vault.reapplyUnsentChanges(
            parseUnsentExport(bytes),
            keys: parseUnsentExportKeys(bytes),
            accountKeyRing: ring,
          );

      var result = await import(const []);
      expect(
        result.notApplied.where((n) => n.contains(entry.id)),
        hasLength(1),
        reason: 'today\'s key alone: ${result.notApplied}',
      );
      result = await import([rotated.pk, stranger.pk]);
      expect(
        result.notApplied.where((n) => n.contains(entry.id)),
        hasLength(1),
        reason: 'a key this account never had: ${result.notApplied}',
      );
      await vault.reloadData();
      expect(
        vault.allEntries.map((e) => e.name),
        isNot(contains('before rotation')),
      );

      result = await import([rotated.pk, earlierPk]);
      expect(
        result.notApplied.where((n) => n.contains(entry.id)),
        isEmpty,
        reason: '${result.notApplied}',
      );
      expect(result.applied, greaterThanOrEqualTo(1));
      await vault.reloadData();
      final back = vault.allEntries.singleWhere(
        (e) => e.name == 'before rotation',
      );
      expect(back.fields.single.value, 'kept');

      final row = (await db.getDirtyObjects()).singleWhere(
        (r) => r['id'] == back.id && r['object_type'] == 'entry',
      );
      bool signedBy(Uint8List pk) => crypto.verifyDetached(
        signature: row['client_signature'] as Uint8List,
        message: crypto.buildSyncSignatureData(
          id: row['id'] as String,
          objectType: 'entry',
          parentRef: row['parent_ref'] as String?,
          targetUserId: null,
          isDeleted: 0,
          version: row['version'] as int,
          payloadHashHex: row['payload_hash'] as String,
        ),
        publicKey: pk,
      );
      expect(signedBy(rotated.pk), isTrue, reason: 'sent with today\'s key');
      expect(signedBy(earlierPk), isFalse);
      await auth.lock();
    },
    timeout: const Timeout(Duration(minutes: 3)),
  );
}
