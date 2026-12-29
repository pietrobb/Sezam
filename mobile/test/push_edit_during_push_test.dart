// Review 526419e #2: an edit saved while a push was out was marked clean
// with the version that was sent, so it never reached the server. Now the
// server's answer ends nothing (package 3.2): the edit stays unsent and goes
// out next, and what was sent goes again until a pull has brought it.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/below_refused.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/push_only_phone.dart';

void main() {
  late Directory appDir;
  final phone = PushOnlyPhone();
  final db = DatabaseService();

  Future<List<List<Object?>>> unsent() async => [
    for (final row in await db.getDirtyObjects()) [row['id'], row['version']],
  ];
  List<List<Object?>> sent() => [
    for (final o in phone.requests.last) [o['id'], o['version']],
  ];

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_push_edit_');
    await phone.open(appDir.path);
  });

  tearDownAll(() async {
    VaultService().lock();
    await db.close();
    await appDir.delete(recursive: true);
  });

  test('an edit saved during the push stays dirty and goes out next', () async {
    final id = await phone.newItem();
    phone.during = () => phone.edit(id, 'typed on');
    final result = await phone.sync.push();
    expect(result.accepted, 1);
    expect(result.notConfirmed, isNotNull, reason: 'no pull came');
    expect(sent(), [
      [id, 1],
    ]);
    expect(await unsent(), [
      [id, 2],
    ]);

    await phone.sync.push();
    expect(sent(), [
      [id, 2],
    ]);
    // Accepted is not arrived: the same goes again until a pull brings it.
    expect(await unsent(), [
      [id, 2],
    ]);
    await phone.sync.push();
    expect(sent(), [
      [id, 2],
    ]);
    await allArrived();
    expect(await unsent(), isEmpty);
  });

  test('one that was typed on since it was chosen waits for the next round, '
      'and is sent whole then', () async {
    final id = await phone.newItem();
    final (going: going, stays: _) = await VaultService().rowsToSend();
    await phone.edit(id, 'typed on');
    expect(await VaultService().readyToSend(going), isEmpty);
    expect(await db.sentVersions(id), isEmpty, reason: 'nothing went out');
    expect(await unsent(), [
      [id, 2],
    ]);
    await allArrived();
  });

  test('gone from the server, and its copy was one the pulls refused: the '
      'user is asked, nothing is put on top by itself', () async {
    final hash = 'c' * 64;
    for (final asks in [false, true]) {
      final id = await phone.newItem();
      await allArrived();
      await phone.edit(id, 'two');
      phone.refuses[id] = {
        'error': 'conflict',
        'code': collectedObjectCode,
        'server_version': 5,
        'server_payload_hash': hash,
      };
      if (asks) {
        await db.setSetting(
          refusedCopiesSetting,
          jsonEncode({
            id: [5, hash],
          }),
        );
      }
      await phone.sync.push();
      final base = (await db.getObject(id))!['base_version'];
      expect(base, asks ? 1 : 5);
      expect([
        for (final c in await db.getSyncConflicts()) c['object_id'],
      ], asks ? [id] : isEmpty);
      await db.dropUnsent([id]);
    }
  });

  test('a failed acknowledgement leaves everything retryable', () async {
    final id = await phone.newItem();
    final other = '2'.padLeft(26, '0');
    await db.upsertObject(
      id: other,
      objectType: 'envelope',
      payload: Uint8List(100),
      version: 1,
      payloadHash: '0' * 64,
      clientSignature: Uint8List(64),
      queued: true,
    );
    final database = await db.database;
    await database.execute(
      'CREATE TRIGGER fail_ack BEFORE DELETE ON outbox '
      "WHEN OLD.object_id = '$other' "
      "BEGIN SELECT RAISE(ABORT, 'simulated ack failure'); END",
    );
    try {
      await expectLater(
        phone.sync.push(),
        throwsA(
          predicate<Object>(
            (e) => e.toString().contains('simulated ack failure'),
          ),
        ),
      );
      expect({for (final row in await unsent()) row.first}, {id, other});
    } finally {
      await database.execute('DROP TRIGGER fail_ack');
    }
    await phone.sync.push();
    expect({for (final o in phone.requests.last) o['id']}, {id, other});
    expect([for (final row in await unsent()) row.first], [id]);
  });
}
