// R1 on the phone (plan 3.7 / WP10, review C11; operator hard rule: no x1
// may stay open). Bob's phone reads the team folder Ops through the admin's
// access envelope. The server then loses that envelope (a restore or a
// reseed without it) while the log still lets Bob hold the key; the full
// resync took the server's rows and the key with them, and every item of Ops
// was unreadable on the phone for good. The key is now kept, append-only,
// before the mirror is replaced; a password change re-wraps what is kept
// (D2: the old password opens none of it).
// tests/test_r13_phone_key_store.py sets it up and runs this file with
// SEZAM_X3_* set; without them the test is skipped. It reads the store only
// through SQL and its documented format (as the desktop's
// src/sezam/vault/key_store.py), so it runs on the code before the store.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto_pkg;
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/crypto_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

import 'support/real_server_phone.dart';

Uint8List _subkey(Uint8List kek, String context) => Uint8List.fromList(
  crypto_pkg.Hmac(crypto_pkg.sha256, kek).convert(utf8.encode(context)).bytes,
);

/// The key of a key_store row under [kek], or null: XChaCha20-Poly1305 under
/// HMAC(KEK, wrap context), the AAD binding id, KEK id, source and binding,
/// and an HMAC over AAD || key (docs/TECHNICKA_DOKUMENTACIA.md, R1).
Uint8List? _openRow(Map<String, Object?> row, Uint8List kek) {
  List<int> field(Object? value) {
    final raw = value == null ? const <int>[] : utf8.encode(value as String);
    final n = raw.length;
    return [
      value == null ? 0 : 1,
      (n >> 24) & 0xff,
      (n >> 16) & 0xff,
      (n >> 8) & 0xff,
      n & 0xff,
      ...raw,
    ];
  }

  final aad = Uint8List.fromList([
    ...utf8.encode('sezam/key-store/wrap/v1'),
    for (final column in [
      'id',
      'kek_id',
      'source',
      'team_genesis',
      'team_folder',
      'team_author',
    ])
      ...field(row[column]),
  ]);
  final crypto = CryptoService();
  final blob = row['wrapped']! as Uint8List;
  final n = crypto.aeadNonceBytes;
  final Uint8List raw;
  try {
    raw = crypto.aeadDecrypt(
      ciphertext: Uint8List.sublistView(blob, n),
      additionalData: aad,
      nonce: Uint8List.sublistView(blob, 0, n),
      key: _subkey(kek, 'sezam/key-store/wrap/v1'),
    );
  } catch (_) {
    return null;
  }
  final mac = crypto_pkg.Hmac(
    crypto_pkg.sha256,
    _subkey(kek, 'sezam/key-store/mac/v1'),
  ).convert([...aad, ...raw]).toString();
  return mac == row['key_mac'] ? raw : null;
}

void main() {
  final serverUrl = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];

  test(
    'a full resync keeps the key of a folder the log still gives; a password '
    'change re-wraps it',
    () async {
      final cfg =
          jsonDecode(File('$dir/config.json').readAsStringSync())
              as Map<String, dynamic>;
      final key = cfg['key'] as String;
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
        const expected = {'anchor-secret': 'must-stay-sealed'};
        expect(passwords(vault), expected, reason: 'through the envelope');

        Future<bool> hasStore() async =>
            (await (await DatabaseService().database).rawQuery(
              "SELECT 1 FROM sqlite_master WHERE name = 'key_store'",
            )).isNotEmpty;
        Future<List<Map<String, Object?>>> kept() async {
          expect(await hasStore(), isTrue, reason: 'no key store');
          return (await DatabaseService().database).rawQuery(
            'SELECT * FROM key_store ORDER BY slot',
          );
        }

        // The end of the pull kept it (asserted below, after the x1 check).
        final keptByPull = await hasStore()
            ? [for (final row in await kept()) row['id']]
            : null;

        // A phone that came to this version after that pull (the 10 -> 11
        // upgrade adds an empty store): the full resync keeps first.
        await DatabaseService().close();
        final path = await DatabaseService.vaultDbPath();
        final old = await databaseFactory.openDatabase(path);
        await old.execute('DROP TABLE IF EXISTS key_store');
        await old.execute('DROP TABLE IF EXISTS key_store_rewrap');
        await old.setVersion(10);
        await old.close();
        expect(await DatabaseService().getAllObjects(), isNotEmpty);

        // The server loses Bob's envelope; the log still gives him Ops.
        await handshake(dir!, 'lost');
        await sync.fullResync(confirmed: true);
        await vault.reloadData();
        expect(
          (await DatabaseService().getAllObjects()).where(
            (row) => row['object_type'] == 'envelope',
          ),
          isEmpty,
          reason: 'the mirror holds no envelope any more',
        );
        expect(
          passwords(vault),
          expected,
          reason: 'the full resync dropped the key of Ops (x1)',
        );
        expect(keptByPull, contains(key), reason: 'the end of the pull');
        final raw = await DatabaseService().database;
        final rows = await kept();
        final ofKey = rows.where((row) => row['id'] == key).toList();
        expect(ofKey, hasLength(1));
        expect(ofKey.single['source'], 'envelope');
        expect(ofKey.single['state'], 'held');
        expect(ofKey.single['team_folder'], cfg['ops']);

        // Append-only: no row is replaced, changed or deleted, and a second
        // first row under a held id is refused.
        final before = jsonEncode([
          for (final row in rows) {...row, 'wrapped': '${row['wrapped']}'},
        ]);
        final first = ofKey.single;
        for (final sql in [
          'DELETE FROM key_store',
          "UPDATE key_store SET wrapped = x'00'",
          'UPDATE key_store SET kept_at = kept_at + 1',
          "UPDATE key_store SET kek_id = 'another'",
          "UPDATE key_store SET team_author = 'someone'",
        ]) {
          await expectLater(raw.execute(sql), throwsA(anything), reason: sql);
        }
        for (final row in [
          {...first, 'key_mac': 'f' * 64},
          {...first, 'slot': null, 'key_mac': 'e' * 64},
        ]) {
          await expectLater(
            raw.rawInsert(
              'INSERT OR REPLACE INTO key_store (slot, id, conflict_of, '
              'wrapped, kek_id, key_mac, source, kept_at) '
              'VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
              [
                row['slot'],
                row['id'],
                row['conflict_of'],
                row['wrapped'],
                row['kek_id'],
                row['key_mac'],
                row['source'],
                row['kept_at'],
              ],
            ),
            throwsA(anything),
            reason: 'a row replaced by $row',
          );
        }
        expect(
          jsonEncode([
            for (final row in await kept())
              {...row, 'wrapped': '${row['wrapped']}'},
          ]),
          before,
        );

        // D2: a password change on the phone moves every kept key under the
        // new KEK in its own transaction; the old KEK opens none.
        final oldKek = Uint8List.fromList(vault.currentKek!);
        for (final row in await kept()) {
          expect(_openRow(row, oldKek), isNotNull, reason: '${row['id']}');
        }
        final changed = await auth.publishTeamAnchor(
          currentPassword: cfg['password'] as String,
          newPassword: cfg['new_password'] as String,
        );
        expect(changed.success, isTrue, reason: changed.error);
        await net.settle();
        await sync.sync();
        final newKek = Uint8List.fromList(vault.currentKek!);
        expect(newKek, isNot(oldKek));
        final after = await kept();
        expect(after.map((row) => row['id']), contains(key));
        for (final row in after) {
          expect(_openRow(row, newKek), isNotNull, reason: '${row['id']}');
          expect(_openRow(row, oldKek), isNull, reason: '${row['id']}');
        }
        await auth.lock();
        await net.settle();

        final r = await auth.unlockOffline(
          password: cfg['new_password'] as String,
        );
        expect(r.success, isTrue, reason: r.error);
        await net.settle();
        await vault.reloadData();
        expect(passwords(vault), expected, reason: 'kept under the new KEK');

        // D3: the admin withdraws Bob's access to Ops. The kept key stays on
        // the phone and opens nothing; nothing is written under it.
        await handshake(dir, 'withdrawn');
        await sync.pull();
        await vault.reloadData();
        expect(passwords(vault), isEmpty, reason: 'the log no longer gives it');
        expect((await kept()).map((row) => row['id']), contains(key));
        await expectLater(
          vault.createEntry(
            parentRef: cfg['ops'] as String,
            name: 'after-withdrawal',
            fields: const [],
          ),
          throwsA(anything),
        );
        expect(await DatabaseService().getDirtyObjects(), isEmpty);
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
