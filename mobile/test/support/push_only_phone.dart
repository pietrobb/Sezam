// A phone without a real server (package 3.2): what is typed on it stays unsent
// until a pull brings it back.

import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'real_server_phone.dart';

/// An unlocked phone, all of it arrived, whose server takes every push (but
/// [refuses]) and answers nothing else: no pull confirms what was sent.
class PushOnlyPhone {
  /// The objects of each push.
  final requests = <List<Map<String, dynamic>>>[];

  /// Runs once, while the next push is out.
  Future<void> Function()? during;
  int commitSeq = 1;

  /// What the server answers for these ids instead of taking them.
  final refuses = <String, Map<String, Object?>>{};
  late final SyncService sync;

  Future<void> open(String dir) async {
    await setUpPhone(dir);
    initPhoneCrypto();
    await VaultService().createVault('correct horse battery');
    await allArrived();
    final client = MockClient((request) async {
      if (request.method != 'POST') return http.Response('{}', 503);
      if (request.bodyBytes.length > 16 * 1024 * 1024) {
        return http.Response('{"detail": "body too large"}', 413);
      }
      final objects = ((jsonDecode(request.body) as Map)['objects'] as List)
          .cast<Map<String, dynamic>>();
      if (objects.length > 1000) {
        return http.Response('{"detail": "too many objects"}', 422);
      }
      requests.add(objects);
      final hook = during;
      during = null;
      if (hook != null) await hook();
      return http.Response(
        jsonEncode({
          'accepted': [
            for (final o in objects)
              if (!refuses.containsKey(o['id']))
                {'id': o['id'], 'commit_seq': commitSeq},
          ],
          'conflicts': [
            for (final o in objects)
              if (refuses[o['id']] case final why?) {'id': o['id'], ...why},
          ],
        }),
        200,
      );
    });
    http.runWithClient(() {
      sync = SyncService()..configure('https://sezam.test');
    }, () => client);
    sync.setToken('jwt');
  }

  /// A new item in the root, as its editor stores it.
  Future<String> newItem() async => (await VaultService().createEntry(
    parentRef: VaultService().rootNodeId!,
    name: 'x',
    fields: const [],
  )).id;

  Future<void> edit(String id, String name) =>
      VaultService().updateEntry(entryId: id, name: name);

  /// The copy of [id] a pull brings: [version] with [hash], signed by
  /// [signer] (this account).
  Future<List<Map<String, dynamic>>> pulls(
    String id,
    int version,
    String hash, {
    String? signer,
    int commitSeq = 7,
  }) => DatabaseService().applyPullAndCommitCheckpoint(
    objects: [
      {
        'id': id,
        'object_type': 'entry',
        'payload': Uint8List(100),
        'parent_ref': VaultService().rootNodeId,
        'version': version,
        'is_deleted': 0,
        'payload_hash': hash,
        'client_signature': Uint8List(64),
        'signer_id': signer ?? VaultService().userId,
        'commit_seq': commitSeq,
      },
    ],
    seq: commitSeq,
    checkpointKey: 'sync_checkpoint:test',
    encryptedCheckpoint: 'x',
    userId: VaultService().userId,
  );
}

/// The server took all that waits here, and a pull brought it back.
Future<void> allArrived() async {
  final db = DatabaseService();
  await db.applyPullAndCommitCheckpoint(
    objects: [
      for (final row in await db.getDirtyObjects())
        {
          ...{...row}..remove('queued'),
          'commit_seq': 1,
          'signer_id': VaultService().userId,
        },
    ],
    seq: 1,
    checkpointKey: 'sync_checkpoint:test',
    encryptedCheckpoint: 'x',
    userId: VaultService().userId,
  );
}
