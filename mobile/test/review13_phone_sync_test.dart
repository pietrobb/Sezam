// Review c78fd19 (R13-5, as on the web):
// * an edit after a push whose reply was lost was a conflict with the phone's
//   own push: the phone now remembers what it sent (own_earlier_push);
// * a delta pull could take a folder or entry back to an older version.
// Its third point, an edit queued before the base was kept (schema v8), took
// the server's copy one version below as its base. A number alone does not
// say so (package 3.2, rule 2 of "must not"): it is a question now.

import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/push_only_phone.dart';

void main() {
  late Directory appDir;
  final phone = PushOnlyPhone();
  const bob = '01JB0000000000000000000000';

  Future<Map<String, dynamic>> row(String id) async =>
      (await DatabaseService().getObject(id))!;

  /// The server takes the push; its reply never arrives. The hash sent.
  Future<String> pushLost(String id) async {
    phone.during = () => throw http.ClientException('connection reset');
    await expectLater(phone.sync.push(), throwsA(anything));
    return phone.requests.last.singleWhere((o) => o['id'] == id)['payload_hash']
        as String;
  }

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_r13_sync_');
    await phone.open(appDir.path);
  });

  tearDownAll(() async {
    VaultService().lock();
    await DatabaseService().close();
    await appDir.delete(recursive: true);
  });

  test('an edit after a push whose reply was lost is no conflict', () async {
    final id = await phone.newItem();
    await allArrived();
    await phone.edit(id, 'two'); // made on v1
    final sent = await pushLost(id);
    await phone.edit(id, 'three'); // edited again, still on v1
    // The server committed v2: this phone's own push.
    expect(await phone.pulls(id, 2, sent), isEmpty); // c78fd19: a conflict
    expect(await DatabaseService().getSyncConflicts(), isEmpty);
    final queued = await row(id);
    expect([queued['version'], queued['queued']], [3, 1]);
    expect([queued['base_version'], queued['base_hash']], [2, sent]);
    await allArrived();
  });

  test('another device\'s copy still is a conflict', () async {
    final id = await phone.newItem();
    await allArrived();
    await phone.edit(id, 'two');
    await pushLost(id);
    await phone.edit(id, 'three');
    final conflicts = await phone.pulls(id, 2, 'b' * 64, signer: bob);
    expect(conflicts.map((c) => c['id']), [id]);
    await DatabaseService().dropUnsent([id]);
  });

  test('a colleague\'s copy one number below an edit without a base is a '
      'question, never its base', () async {
    // Created here, sent, the reply lost; Bob changed it; typed on twice.
    final id = await phone.newItem();
    await pushLost(id);
    await phone.edit(id, 'two');
    await phone.edit(id, 'three');
    expect((await row(id))['base_version'], isNull);
    final asked = await phone.pulls(id, 2, 'b' * 64, signer: bob);
    expect(asked.map((c) => c['id']), [id]);
    expect((await row(id))['base_version'], isNull);
    expect(VaultService().entries[id]?.name, 'three');
  });

  test('a delta pull never takes a held copy back', () {
    Map<String, dynamic> held({int deleted = 0, int queued = 0}) => {
      'version': 5,
      'payload_hash': 'h5',
      'is_deleted': deleted,
      'commit_seq': 40,
      'queued': queued,
    };
    bool stale(Map<String, dynamic>? h, int v, String hash, {int floor = 10}) =>
        pulledIsStale(
          h,
          objectType: 'entry',
          version: v,
          hash: hash,
          gcFloor: floor,
        );
    expect(stale(held(), 4, 'h4'), isTrue);
    expect(stale(held(), 5, 'other'), isTrue);
    expect(stale(held(), 5, 'h5'), isFalse);
    expect(stale(held(), 6, 'h6'), isFalse);
    expect(stale(null, 1, 'h1'), isFalse);
    // A queued change meets every copy in the core's decision.
    expect(stale(held(queued: 1), 4, 'h4'), isFalse);
    // A tombstone the server collected may come back (SM8) at its version.
    expect(stale(held(deleted: 1), 5, 'other', floor: 50), isFalse);
    expect(stale(held(deleted: 1), 5, 'other'), isTrue);
    // INV-3: never as an older version, whatever the unsigned floor says.
    expect(stale(held(deleted: 1), 3, 'h3', floor: 50), isTrue);
  });
}
