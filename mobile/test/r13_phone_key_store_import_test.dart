// D2 on the phone (R1, review C11; review 2 of the package, B1): every KEK
// move takes the kept keys along, also on a phone whose mirror holds no own
// key row. tests/test_r13_phone_key_store.py sets it up; without SEZAM_X3_*
// the test is skipped.
//
// * mode 'import': Bob's phone holds no own key row in its mirror (Bob never
//   pushed one; a phone whose server lost them in a restore is the same
//   after its full resync). Bob imports a .sezam-key of his keypair under another salt (made before a
//   password change, say). The vault moves to the backup's KEK, and every
//   kept row with it: before, _moveVaultToBackupKek moved nothing when no
//   own key row needed it, the store stayed under the old KEK, and the next
//   keep quarantined the very keys it held (x1 once the server lost the
//   envelope).
// * mode 'behind': the store is under a KEK neither password derives (what a
//   move that missed it left). A plain unlock with the current password still
//   works: the takeover asks for the previous password on the store's
//   account only while one is at hand (no lockout).

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/crypto_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/key_store.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/key_store_rows.dart';
import 'support/real_server_phone.dart';

void main() {
  final serverUrl = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];

  test(
    'a KEK move takes the kept keys along without an own key row',
    () async {
      final cfg =
          jsonDecode(File('$dir/config.json').readAsStringSync())
              as Map<String, dynamic>;
      final key = cfg['key'] as String;
      final mode = cfg['mode'] as String;
      final password = cfg['password'] as String;
      await setUpPhone('$dir/app');
      final net = Net();
      await http.runWithClient(() async {
        final auth = AuthService();
        final sync = SyncService();
        final vault = VaultService();
        initPhoneCrypto();
        final crypto = CryptoService();
        await vault.init();
        final c = await auth.connectToServer(
          serverUrl: serverUrl!,
          password: password,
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
        const expected = {'anchor-secret': 'must-stay-sealed'};
        expect(passwords(vault), expected, reason: 'through the envelope');
        final db = await DatabaseService().database;
        Future<List<Map<String, Object?>>> kept() =>
            db.rawQuery('SELECT * FROM key_store ORDER BY slot');
        expect((await kept()).map((row) => row['id']), contains(key));
        final oldKek = Uint8List.fromList(vault.currentKek!);

        if (mode == 'behind') {
          await db.transaction(
            (txn) => rewrapKeyStore(
              txn,
              crypto: crypto,
              oldKek: oldKek,
              newKek: crypto.randomBytes(32),
            ),
          );
          expect(await sync.keptKeysBehind(oldKek), isTrue);
          await auth.lock();
          await net.settle();
          final r = await auth.unlockWithPassword(
            password: password,
            username: cfg['username'] as String,
            serverUrl: serverUrl,
          );
          expect(r.needsPreviousPassword, isFalse, reason: 'locked out');
          expect(r.success, isTrue, reason: r.error);
          await net.settle();
          await sync.sync();
          await vault.reloadData();
          expect(passwords(vault), expected, reason: 'after the unlock');
          await auth.lock();
          await net.settle();
          return;
        }

        // Bob's phone holds no own key row: Bob never pushed one (as a
        // phone whose server lost them in a restore, after its full resync).
        final userId = vault.userId!;
        expect(
          await db.query(
            'vault_objects',
            where: "object_type = 'dek' AND owner_id = ?",
            whereArgs: [userId],
          ),
          isEmpty,
          reason: 'an own key row is in the mirror',
        );

        // A .sezam-key of this keypair under another salt.
        final exported = decodeSezamKeyBackup(
          await File(
            await auth.exportSezamKey(
              signingPublicKey: vault.signingPublicKey!,
              encryptionPublicKey: vault.encryptionPublicKey!,
            ),
          ).readAsBytes(),
        );
        final account = crypto.openAccountKeypair(
          exported.encryptedEnvelope,
          oldKek,
          exported.userObjectId,
        );
        final salt = crypto.randomBytes(16);
        final derived = await crypto.deriveBackupKEK(
          password,
          salt,
          timeCost: exported.timeCost,
          memoryCost: exported.memoryCost,
          parallelism: exported.parallelism,
        );
        final backupKek = Uint8List.fromList(derived.sublist(0, 32));
        final genesis = account.confirmedGenesis;
        final other = SezamKeyBackup(
          argon2Salt: salt,
          timeCost: exported.timeCost,
          memoryCost: exported.memoryCost,
          parallelism: exported.parallelism,
          signingPublicKey: exported.signingPublicKey,
          encryptionPublicKey: exported.encryptionPublicKey,
          kekDekId: exported.kekDekId,
          userObjectId: exported.userObjectId,
          encryptedEnvelope: genesis != null
              ? crypto.wrapAccountKeypair(
                  account.keypairData,
                  genesis,
                  backupKek,
                  exported.kekDekId,
                  exported.userObjectId,
                  account.preAnchor,
                )
              : crypto.wrapKeypair(
                  Uint8List.fromList([
                    ...vault.signingSecretKey!,
                    ...vault.encryptionSecretKey!,
                  ]),
                  backupKek,
                  exported.kekDekId,
                  exported.userObjectId,
                ),
        );
        final file = File('$dir/other.sezam-key')
          ..writeAsBytesSync(encodeSezamKeyBackup(other));
        await auth.importSezamKey(filePath: file.path, password: password);
        await net.settle();
        expect(vault.currentKek, backupKek, reason: "the backup's KEK");
        expect(backupKek, isNot(oldKek));

        Future<void> underBackupKek(String when) async {
          final rows = await kept();
          expect(rows.map((row) => row['id']), contains(key));
          expect(rows.map((row) => row['id']).toSet(), hasLength(rows.length));
          for (final row in rows) {
            final id = row['id'];
            expect(
              openKeptRow(row, backupKek),
              isNotNull,
              reason: '$when: $id',
            );
            expect(openKeptRow(row, oldKek), isNull, reason: '$when: $id');
            expect(row['state'], 'held', reason: '$when: $id');
          }
        }

        await underBackupKek('right after the import');
        await sync.sync();
        await vault.reloadData();
        expect(passwords(vault), expected, reason: 'after the import');
        await underBackupKek('after a sync');

        // The server loses the envelope: Ops reads from the moved store.
        await handshake(dir!, 'lost');
        await sync.fullResync(confirmed: true);
        await vault.reloadData();
        expect(passwords(vault), expected, reason: 'kept under the new KEK');
        expect(vault.keysFromKeyStore, contains(key));
        await underBackupKek('after the loss');
        await auth.lock();
        await net.settle();
        final r = await auth.unlockOffline(password: password);
        expect(r.success, isTrue, reason: r.error);
        await vault.reloadData();
        expect(passwords(vault), expected, reason: 'after an offline unlock');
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
