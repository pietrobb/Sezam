// Review 526419e #1: the phone pushed every dirty object in one request. The
// server takes at most 1000 objects / 16 MiB per request and 1 MiB per
// object, so an import or one big note got a 422 on every sync and nothing
// was ever marked pushed. The push is now split, and an object the server
// can never take stays local, reported, without blocking the rest.
// (Envelopes: an item ends only by a pull, package 3.2.)

import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_limits.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/push_only_phone.dart';

void main() {
  late Directory appDir;
  final phone = PushOnlyPhone();

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_push_split_');
    await phone.open(appDir.path);
  });

  tearDownAll(() async {
    VaultService().lock();
    await DatabaseService().close();
    await appDir.delete(recursive: true);
  });

  Future<void> dirty(String id, int size) => DatabaseService().upsertObject(
    id: id,
    objectType: 'envelope',
    payload: Uint8List(size),
    version: 1,
    payloadHash: '0' * 64,
    clientSignature: Uint8List(64),
    queued: true,
  );

  String id(int i) => i.toString().padLeft(26, '0');

  test('1206 objects go out in chunks and all are marked pushed', () async {
    // Seed one import transaction, not 1206 individual durable commits.
    // The push below still exercises the real per-object acknowledgements.
    final batch = (await DatabaseService().database).batch();
    for (var i = 0; i < 1206; i++) {
      batch.insert('vault_objects', {
        'id': id(i),
        'object_type': 'envelope',
        'payload': Uint8List(100),
        'version': 1,
        'is_deleted': 0,
        'payload_hash': '0' * 64,
        'client_signature': Uint8List(64),
        'modified_at': DateTime.now().millisecondsSinceEpoch,
      });
      batch.insert('outbox', {'kind': 'write', 'object_id': id(i)});
    }
    await batch.commit(noResult: true);
    final result = await phone.sync.push();
    expect(result.accepted, 1206);
    expect(phone.requests.length, greaterThan(1));
    expect(phone.requests.every((r) => r.length <= 1000), isTrue);
    expect(await DatabaseService().getDirtyObjects(), isEmpty);
  });

  test('over 16 MiB is split by bytes; an object over 1 MiB stays', () async {
    phone.requests.clear();
    for (var i = 0; i < 20; i++) {
      await dirty(id(5000 + i), 900 * 1024);
    }
    await dirty(id(9999), 1100 * 1024);
    final result = await phone.sync.push();
    expect(result.accepted, 20);
    expect(result.conflicts, 1);
    expect(result.errors.single, contains('1 MiB'));
    expect(phone.requests.length, greaterThan(1));
    final left = await DatabaseService().getDirtyObjects();
    expect(left.map((r) => r['id']), [id(9999)]);
  });

  test('killed between two requests of a long list: all of it is unsent, and '
      'goes again as it was', () async {
    await (await DatabaseService().database).delete('outbox');
    phone.requests.clear();
    final vault = VaultService();
    final ids = <String>{
      for (var i = 0; i < 18; i++)
        (await vault.createEntry(
          parentRef: vault.rootNodeId!,
          name: 'n$i',
          fields: const [],
          notes: 'n' * (680 * 1024),
        )).id,
    };
    phone.during = () async =>
        phone.during = () async => throw const SocketException('killed');
    await expectLater(phone.sync.push(), throwsA(anything));
    expect(phone.requests, hasLength(2));
    Future<Set<Object?>> unsent() async => {
      for (final row in await DatabaseService().getDirtyObjects()) row['id'],
    };
    expect(await unsent(), ids);
    final first = [...phone.requests.expand((r) => r)];
    phone.requests.clear();
    await phone.sync.push();
    Map<Object?, Object?> sent(Iterable<Map<String, dynamic>> objects) => {
      for (final o in objects) o['id']: [o['version'], o['payload_hash']],
    };
    expect(sent(phone.requests.expand((r) => r)), sent(first));
    expect(sent(first).keys, unorderedEquals(ids));
    expect(await unsent(), ids, reason: 'no pull has come');
  });

  test('an entry over 1 MiB is refused when saved', () {
    expect(
      () => requireSyncablePayload(Uint8List(1100 * 1024)),
      throwsA(isA<SyncObjectTooLargeException>()),
    );
    requireSyncablePayload(Uint8List(1024 * 1024));
  });
}
