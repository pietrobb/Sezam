// Review f474fc4 R18-H3 (goal #514), phone: an item queued below a folder
// another device deleted, whose key this phone cannot open, stayed queued for
// good (reviveFoldersOfUnsent refused the folder, the server refuses the item)
// with nothing naming it or dropping it. The desktop has
// 'sezam discard-unopened' (20e0024). The revive now keeps those folders,
// Settings names them and its tile drops the work queued in them.

import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/database_service.dart';

import 'support/real_server_phone.dart';

void main() {
  late Directory appDir;

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_r18_h3_');
    await setUpPhone(appDir.path);
  });

  tearDownAll(() async {
    await DatabaseService().close();
    await appDir.delete(recursive: true);
  });

  test('the work queued in an unopened deleted folder is dropped', () async {
    final service = DatabaseService();
    final db = await service.database;
    Future<void> row(String id, String type, String? parent, int deleted) =>
        db.insert('vault_objects', {
          'id': id,
          'object_type': type,
          'payload': Uint8List(4),
          'parent_ref': parent,
          'version': 2,
          'is_deleted': deleted,
        });
    await row('F', 'node', null, 1); // deleted elsewhere, key not here
    await row('E1', 'entry', 'F', 0); // queued here
    await row('S', 'node', 'F', 0); // a queued folder in it
    await row('E2', 'entry', 'S', 0); // queued below that
    await row('OK', 'entry', 'LIVE', 0); // elsewhere: stays queued
    for (final id in ['E1', 'S', 'E2', 'OK']) {
      await db.rawInsert(
        "INSERT INTO outbox (kind, object_id) VALUES ('write', ?)",
        [id],
      );
    }
    expect((await service.deletedFoldersWithUnsentWork()).map((r) => r['id']), [
      'F',
    ]);

    expect(await service.discardWorkInFolders(['F']), 3);

    final queued = await db.rawQuery(
      "SELECT object_id FROM outbox WHERE kind = 'write'",
    );
    expect(queued.map((r) => r['object_id']), ['OK']);
    final live = await db.rawQuery(
      'SELECT id FROM vault_objects WHERE is_deleted = 0 ORDER BY id',
    );
    expect(live.map((r) => r['id']), ['OK']);
    expect(await service.deletedFoldersWithUnsentWork(), isEmpty);
  });

  test('the revive keeps the folders it cannot open and Settings offers the '
      'drop', () {
    final vault = File(
      'lib/services/vault_service.dart',
    ).readAsStringSync().replaceAll('\r\n', '\n');
    final start = vault.indexOf('reviveFoldersOfUnsent() =>');
    final revive = vault.substring(start, vault.indexOf('\n  });\n', start));
    expect(revive.contains('unopenedDeletedFolders = unopened'), isTrue);
    expect('unopened.add(id)'.allMatches(revive).length, 2);
    expect(
      vault.contains('_db.discardWorkInFolders(unopenedDeletedFolders)'),
      isTrue,
    );
    final settings = File(
      'lib/screens/settings_screen.dart',
    ).readAsStringSync();
    expect(settings.contains('?_unopenedFolderWorkTile()'), isTrue);
    expect(settings.contains('_vault.discardWorkInUnopenedFolders()'), isTrue);
  });
}
