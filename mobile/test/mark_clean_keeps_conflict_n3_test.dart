// Review d150605 N3: an accepted push dropped every open question of the
// object. A pull that ran while the push was out could hold aside a later
// change from another device; it was wiped and the question never asked.
// Now (package 3.2) the server's answer ends no question at all: an edit with
// one is not sent, and only a pull that ends the edit, or moves what it builds
// on, takes the question with it.

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/push_only_phone.dart';

void main() {
  late Directory appDir;
  final phone = PushOnlyPhone();
  final db = DatabaseService();
  const bob = '01JB0000000000000000000000';

  Future<List<int?>> asked(String id) async => [
    for (final row in await db.getSyncConflicts())
      if (row['object_id'] == id) row['server_commit_seq'] as int?,
  ];

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_mark_clean_');
    await phone.open(appDir.path);
  });

  tearDownAll(() async {
    VaultService().lock();
    await db.close();
    await appDir.delete(recursive: true);
  });

  test('a later change pulled during the push keeps its conflict', () async {
    final id = await phone.newItem();
    phone.commitSeq = 7;
    phone.during = () async {
      expect(
        await phone.pulls(id, 2, 'b' * 64, signer: bob, commitSeq: 9),
        hasLength(1),
      );
    };
    await phone.sync.push();
    expect(await asked(id), [9]);
  });

  test('an edit with an open question is not sent, and it is named; the '
      'question goes when the pull takes what the edit was', () async {
    final id = await phone.newItem();
    await phone.sync.push();
    final sent = (await db.getObject(id))!['payload_hash'] as String;
    await phone.edit(id, 'typed on');
    expect(
      await phone.pulls(id, 1, 'b' * 64, signer: bob, commitSeq: 10),
      hasLength(1),
    );
    phone.requests.clear();
    final result = await phone.sync.push();
    expect([
      for (final request in phone.requests)
        for (final o in request) o['id'],
    ], isNot(contains(id)));
    expect(result.errors, contains(startsWith('$id: changed on another')));
    expect(await asked(id), [10]);
    // The server has my own copy after all: the edit builds on it.
    expect(await phone.pulls(id, 1, sent, commitSeq: 11), isEmpty);
    expect(await asked(id), isEmpty);
    expect((await db.getObject(id))!['base_hash'], sent);
  });
}
