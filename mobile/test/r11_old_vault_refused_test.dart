// R11 part 3 (review 11 of de4a8891): one schema. The phone upgraded a vault
// database of any older version on open (v1..v9: columns, the is_dirty flag
// into the outbox, a rejoin from settings into the outbox). Nobody runs
// those versions; an older database is refused, left as it is, and the
// vault is made again.

import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

import 'support/real_server_phone.dart';

void main() {
  late Directory appDir;

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_r11_old_vault_');
    await setUpPhone(appDir.path);
  });

  tearDownAll(() async {
    await DatabaseService().close();
    await appDir.delete(recursive: true);
  });

  test('a v9 database is refused and left as it is', () async {
    await DatabaseService().close();
    final path = await DatabaseService.vaultDbPath();
    await databaseFactory.deleteDatabase(path);
    final old = await databaseFactory.openDatabase(
      path,
      options: OpenDatabaseOptions(
        version: 9,
        onCreate: (db, _) async {
          await db.execute('''
            CREATE TABLE vault_objects (
              id TEXT PRIMARY KEY, object_type TEXT NOT NULL,
              payload BLOB NOT NULL, is_dirty INTEGER NOT NULL DEFAULT 0)
          ''');
          await db.insert('vault_objects', {
            'id': 'E1',
            'object_type': 'entry',
            'payload': Uint8List(4),
            'is_dirty': 1,
          });
        },
      ),
    );
    await old.close();
    final before = File(path).readAsBytesSync();

    await expectLater(
      DatabaseService().database,
      throwsA(
        isA<VaultSchemaRefused>().having(
          (e) => e.toString(),
          'message',
          contains('Create the vault again'),
        ),
      ),
    );
    expect(File(path).readAsBytesSync(), before);
  });

  test(
    'a rejoin stage keeps its place in the outbox; done, it leaves',
    () async {
      await DatabaseService().close();
      await databaseFactory.deleteDatabase(await DatabaseService.vaultDbPath());
      final db = DatabaseService();
      final raw = await db.database;
      await raw.insert('outbox', {'kind': 'write', 'object_id': 'E1'});
      await db.putOutboxOperation(outboxRejoin, 'resync');
      Future<List<String>> kinds() async => [
        for (final row in await raw.query('outbox', orderBy: 'seq'))
          '${row['kind']}:${row['body']}',
      ];
      expect(await kinds(), ['write:null', 'rejoin:resync']);
      await db.putOutboxOperation(outboxRejoin, 'rejoin');
      await db.putOutboxOperation(outboxRejoin, 'resync');
      expect(await kinds(), ['write:null', 'rejoin:resync']);
      await db.dropOutboxOperation(outboxRejoin);
      expect(await db.outboxOperation(outboxRejoin), isNull);
    },
  );
}
