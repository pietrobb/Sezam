// Review d150605 N2: an edit saved while a push of the same entry was out
// stayed dirty (526419e #2), and the next pull brought back this device's own
// pushed copy as a "conflict" against it. Only a server copy other than the
// one the edit is based on is a conflict.

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/push_only_phone.dart';

void main() {
  late Directory appDir;
  late String entryId;
  final phone = PushOnlyPhone();
  final db = DatabaseService();

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_own_push_');
    await phone.open(appDir.path);
  });

  tearDownAll(() async {
    VaultService().lock();
    await db.close();
    await appDir.delete(recursive: true);
  });

  test(
    'own pushed copy pulled back under a newer edit is no conflict',
    () async {
      entryId = await phone.newItem();
      phone.during = () => phone.edit(entryId, 'typed on');
      await phone.sync.push();

      final sent = phone.requests.single.single;
      expect(
        await phone.pulls(entryId, 1, sent['payload_hash'] as String),
        isEmpty,
      );
      expect(await db.getSyncConflicts(), isEmpty);
      final dirty = await db.getDirtyObjects();
      expect(dirty.map((r) => [r['id'], r['version'], r['base_version']]), [
        [entryId, 2, 1],
      ]);
    },
  );

  test('a change from another device still is a conflict', () async {
    final conflicts = await phone.pulls(
      entryId,
      2,
      'b' * 64,
      signer: '01JB0000000000000000000000',
      commitSeq: 8,
    );
    expect(conflicts.map((c) => c['id']), [entryId]);
    expect(await db.getSyncConflicts(), hasLength(1));
  });
}
