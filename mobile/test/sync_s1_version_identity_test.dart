// Sync redesign S1 (docs/SYNC_SINGLE_SOURCE.md, point 1): a version is the
// pair (number, payload hash). The phone keeps the server copy a row builds
// on (base_version, base_hash) on the row itself, sends it with every update
// and compares the pair - never the number alone - when it decides whether a
// copy is its own.

import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/push_only_phone.dart';

void main() {
  late Directory appDir;
  final phone = PushOnlyPhone();
  final db = DatabaseService();
  late String entryId;

  Future<Map<String, dynamic>> row(String id) async =>
      (await db.getObject(id))!;

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_s1_');
    await phone.open(appDir.path);
    entryId = await phone.newItem();
    await allArrived();
  });

  tearDownAll(() async {
    VaultService().lock();
    await db.close();
    await appDir.delete(recursive: true);
  });

  test('an update names its server copy as (version, hash); a create names none', () async {
    final base = (await row(entryId))['payload_hash'];
    await phone.edit(entryId, 'b');
    await phone.edit(entryId, 'c'); // a second local edit keeps the base
    final newId = await phone.newItem();
    await phone.sync.push();
    final sent = {for (final o in phone.requests.single) o['id']: o};
    expect(sent[entryId]!['version'], 3);
    expect(sent[entryId]!['base_version'], 1);
    expect(sent[entryId]!['base_payload_hash'], base);
    expect(sent[newId]!.containsKey('base_version'), isFalse);
    expect(sent[newId]!.containsKey('base_payload_hash'), isFalse);
    // Accepted moves nothing; the pushed copy is the new base once a pull
    // brought it (package 3.2).
    expect((await row(entryId))['queued'], 1);
    expect((await row(entryId))['base_version'], 1);
    await allArrived();
    expect((await row(entryId))['queued'], 0);
    expect((await row(entryId))['base_version'], 3);
    expect(
      (await row(entryId))['base_hash'],
      (await row(entryId))['payload_hash'],
    );
  });

  test('same number, other content saved during the push stays unsent', () async {
    await phone.edit(entryId, 'e');
    // A re-seal while the push is out: same version number, other content.
    phone.during = () => db.upsertObject(
      id: entryId,
      objectType: 'entry',
      payload: Uint8List(100),
      version: 4,
      payloadHash: 'f' * 64,
      clientSignature: Uint8List(64),
      queued: true,
    );
    await phone.sync.push();
    final local = await row(entryId);
    expect(local['queued'], 1);
    expect(local['payload_hash'], 'f' * 64);
    expect(local['base_version'], 3, reason: 'only a pull moves it');
  });

  test('a pulled copy is this edit\'s base only when number and hash match', () async {
    // The local row: unsent (4, f), after (4, e) was sent, from the test above.
    final e = phone.requests.last.single['payload_hash'] as String;
    expect(await phone.pulls(entryId, 4, e), isEmpty);
    expect((await row(entryId))['payload_hash'], 'f' * 64);
    expect((await row(entryId))['queued'], 1);
    // It now builds on what the server took: (4, e), not on (3, c).
    expect((await row(entryId))['base_version'], 4);
    expect((await row(entryId))['base_hash'], e);

    final asked = await phone.pulls(entryId, 4, '9' * 64);
    expect(asked.map((c) => c['id']), [entryId]);
    expect((await db.getSyncConflict(entryId))!['server_payload_hash'], '9' * 64);
    expect((await row(entryId))['payload_hash'], 'f' * 64);
  });

  test('what I sent is my own copy only when I signed it', () async {
    final id = await phone.newItem();
    await phone.sync.push();
    final sent = (await row(id))['payload_hash'] as String;
    await phone.edit(id, 'typed on');
    const bob = '01JB0000000000000000000000';
    expect(await phone.pulls(id, 1, sent, signer: bob), hasLength(1));
    expect((await row(id))['base_version'], isNull);
  });
}
