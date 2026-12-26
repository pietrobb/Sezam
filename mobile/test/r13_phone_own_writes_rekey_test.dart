// R13 b3 (int10-e review 2, B3), phone: what this account sent and a re-key
// left on a key it replaced goes out again under the folder's current key
// (VaultService._resealOwnSent), each condition with its case. The desktop's
// may_reseal ("mine") and the page's resealOwnWritesUnderSuccessors do it too.
// The whole way, with a server: tests/test_r13_phone_own_writes_rekey.py.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/models/vault_models.dart';
import 'package:sezam_mobile/services/below_refused.dart';
import 'package:sezam_mobile/services/crypto_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_limits.dart';
import 'package:sezam_mobile/services/sync_service.dart'
    show notServedSetting, retiredKeyHeldSetting;
import 'package:sezam_mobile/services/team_log.dart';
import 'package:sezam_mobile/services/team_log_client.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

/// A key of the folder this phone does not hold.
const newest = '01JD0000000000000000000009';
const other = '01JM0000000000000000000002';

void main() {
  final db = DatabaseService();
  final vault = VaultService();
  final crypto = CryptoService();
  late Directory dir;
  late String root, fin, sub, x, y, first;

  List<EntryField> password(String value) => [
    EntryField(key: 'password', value: value, sensitive: true),
  ];

  Future<Map<String, dynamic>> row(String id) async =>
      (await db.getObject(id))!;

  /// The server took everything queued.
  Future<void> sent() async {
    for (final row in await db.getDirtyObjects()) {
      await db.markClean(
        row['id'] as String,
        1,
        version: row['version'] as int,
        isDeleted: row['is_deleted'] as int,
        payloadHash: row['payload_hash'] as String?,
      );
    }
  }

  Future<void> set(String id, Map<String, Object?> values) async =>
      (await db.database).update(
        'vault_objects',
        values,
        where: 'id = ?',
        whereArgs: [id],
      );

  /// Fin holds Sub; x is in Fin, y in Sub: sent, under Fin's first key.
  setUp(() async {
    dir = await Directory.systemTemp.createTemp('sezam_b3_');
    await setUpPhone(dir.path);
    initPhoneCrypto();
    await vault.createVault('correct horse battery');
    root = vault.rootNodeId!;
    fin = (await vault.createNode(name: 'Fin', parentRef: root)).id;
    sub = (await vault.createNode(name: 'Sub', parentRef: fin)).id;
    Future<String> item(String name, String parent) async =>
        (await vault.createEntry(
          parentRef: parent,
          name: name,
          fields: password('of $name'),
        )).id;
    x = await item('x', fin);
    y = await item('y', sub);
    first = crypto.entryPayloadDekId((await row(x))['payload'] as Uint8List);
    await sent();
    await vault.keepAllOpenable();
  });

  tearDown(() async {
    vault.lock();
    await db.close();
    await dir.delete(recursive: true);
  });

  Future<String> newKey() async {
    final before = {
      for (final row in await db.getObjectsByType('dek')) row['id'],
    };
    await vault.createRootDEK();
    final made = (await db.getObjectsByType(
      'dek',
    )).singleWhere((row) => !before.contains(row['id']))['id'];
    await sent();
    return made as String;
  }

  /// The log of a team whose folder Fin has had [keys], the last one current.
  void logSays(
    List<String> keys, {
    String? author,
    String level = 'write',
    String role = 'admin',
    bool stale = false,
  }) {
    final me = vault.userId!;
    final team = TeamState()..genesisHash = 'ab' * 32;
    team.members[me] = TeamMember('11' * 32, '22' * 32, role, true);
    team.members[other] = TeamMember('33' * 32, '44' * 32, 'member', true);
    team.access[fin] = {me: level};
    team.folders[fin] = [
      for (final key in keys) [key, author ?? me],
    ];
    for (var i = 0; i < keys.length; i++) {
      team.dekIndex[keys[i]] = [fin, i];
    }
    if (stale) team.stale[fin] = {other};
    vault.teamLog = LocalTeamLog(const [], team);
  }

  Future<Set<String>> resealed() async {
    await vault.resealUnsentOnCurrentKeys();
    return {
      for (final row in await db.getDirtyObjects())
        if (const {'node', 'entry'}.contains(row['object_type']))
          row['id'] as String,
    };
  }

  Future<Uint8List> raw(String key) async => crypto.unwrapDEK(
    (await row(key))['payload'] as Uint8List,
    vault.currentKek!,
    key,
  );

  bool signed(Map<String, dynamic> row) => crypto.verifyDetached(
    signature: row['client_signature'] as Uint8List,
    message: crypto.buildSyncSignatureData(
      id: row['id'] as String,
      objectType: row['object_type'] as String,
      parentRef: row['parent_ref'] as String?,
      targetUserId: null,
      isDeleted: row['is_deleted'] as int,
      version: row['version'] as int,
      payloadHashHex: row['payload_hash'] as String,
    ),
    publicKey: vault.signingPublicKey!,
  );

  /// A pulled copy of [id] by [signer] at [version], under [key].
  Future<Map<String, Object?>> served(
    String id,
    int version,
    String key, {
    String value = 'theirs',
    bool deleted = false,
  }) async {
    final payload = crypto.encryptEntryPayload(
      {'name': 'x'},
      {
        'fields': [
          {'key': 'password', 'value': value, 'sensitive': true},
        ],
      },
      await raw(key),
      key,
      id,
      version,
    );
    return {
      'id': id,
      'object_type': 'entry',
      'payload': payload,
      'owner_id': other,
      'signer_id': other,
      'parent_ref': fin,
      'target_user_id': null,
      'version': version,
      'commit_seq': 9,
      'is_deleted': deleted ? 1 : 0,
      'payload_hash': crypto.sha256Hex(payload),
      'client_signature': Uint8List(64),
      'modified_at': 1,
      'write_policy': 'owner_only',
      'access_level': null,
    };
  }

  Future<List<Map<String, dynamic>>> pulled(Map<String, Object?> object) =>
      db.applyPullAndCommitCheckpoint(
        objects: [object],
        seq: 9,
        checkpointKey: 'sync_checkpoint:test',
        encryptedCheckpoint: 'x',
      );

  test('one version up, under the current key, whole, once', () async {
    final data = {
      'fields': [
        {'key': 'password', 'value': 'v', 'sensitive': true},
      ],
      'later': 'a key only another client knows',
    };
    final payload = crypto.encryptEntryPayload(
      {'name': 'x', 'icon': 'i'},
      data,
      await raw(first),
      first,
      x,
      1,
    );
    await set(x, {
      'payload': payload,
      'payload_hash': crypto.sha256Hex(payload),
      'base_hash': crypto.sha256Hex(payload),
      'signer_id': vault.userId,
      'write_policy': 'acl',
    });
    await vault.reloadData(); // no log yet: nothing to do
    expect(await db.getDirtyObjects(), isEmpty);
    final before = await row(x);
    final second = await newKey(), current = await newKey();
    logSays([first, second, current]);
    expect(await resealed(), {fin, sub, x, y});
    final after = await row(x);
    expect(after['version'], 2);
    expect(after['base_version'], 1);
    expect(after['base_hash'], before['payload_hash']);
    expect(after['parent_ref'], fin);
    expect(after['write_policy'], 'acl');
    expect(
      after['payload_hash'],
      crypto.sha256Hex(after['payload'] as Uint8List),
    );
    expect(signed(after), isTrue);
    final (meta, opened) = crypto.decryptEntryParts(
      after['payload'] as Uint8List,
      x,
      2,
      {current: await raw(current)},
    );
    expect(meta, {'name': 'x', 'icon': 'i'});
    expect(opened, data);
    final folder = await row(sub);
    expect(folder['version'], 2);
    expect(
      crypto.decryptEnvelope(folder['payload'] as Uint8List, sub, 2, {
        current: await raw(current),
      }, expectedBlobKind: BlobKind.nodeMeta)['name'],
      'Sub',
    );
    expect(await resealed(), {fin, sub, x, y});
    expect((await row(x))['payload'], after['payload']);
    await sent();
    expect(await resealed(), isEmpty);
    expect((await row(x))['version'], 2);
  });

  group('left as it is:', () {
    Future<void> left(Set<String> ids) async {
      final before = {for (final id in ids) id: await row(id)};
      expect((await resealed()).intersection(ids), isEmpty);
      for (final id in ids) {
        expect((await row(id))['payload'], before[id]!['payload']);
        expect((await row(id))['version'], before[id]!['version']);
      }
    }

    test(
      'what another account signed, whoever the server calls its owner',
      () async {
        logSays([first, await newKey()]);
        await set(x, {'signer_id': other, 'owner_id': vault.userId});
        // Never pulled, and this account's key did not sign it.
        await set(y, {
          'signer_id': null,
          'owner_id': vault.userId,
          'client_signature': Uint8List(64),
        });
        await left({x, y});
      },
    );

    test('a deleted item', () async {
      logSays([first, await newKey()]);
      await set(x, {'is_deleted': 1, 'signer_id': vault.userId});
      await left({x});
    });

    test('under the current key, or without the current key', () async {
      logSays([first]);
      await left({fin, sub, x, y});
      logSays([first, newest]);
      await left({fin, sub, x, y});
    });

    test('where this account may only read, or the folder waits', () async {
      final current = await newKey();
      logSays([first, current], role: 'member', level: 'read');
      await left({fin, sub, x, y});
      logSays([first, current], stale: true);
      await left({fin, sub, x, y});
      logSays([first, current], role: 'member');
      expect(await resealed(), {fin, sub, x, y});
    });

    test('outside the folder of its key', () async {
      final mine = (await vault.createNode(name: 'M', parentRef: root)).id;
      logSays([first, await newKey()]);
      await set(x, {'parent_ref': mine});
      await set(sub, {'parent_ref': mine});
      await left({x, y, sub});
      // Also when that is another team folder.
      final its = await newKey();
      final team = vault.teamLog!.team;
      team.access[mine] = {vault.userId!: 'write'};
      team.folders[mine] = [
        [its, vault.userId!],
      ];
      team.dekIndex[its] = [mine, 0];
      await left({x, y, sub});
    });

    test('a key kept under another record than the log has', () async {
      logSays([first, await newKey()], author: other);
      await left({fin, sub, x, y});
    });

    test('a payload the key it names does not open', () async {
      logSays([first, await newKey()]);
      final payload = Uint8List.fromList(
        (await row(x))['payload'] as List<int>,
      );
      payload[payload.length - 1] ^= 1;
      await set(x, {'payload': payload});
      expect(await resealed(), {fin, sub, y});
      await left({x});
    });

    test('the last version the server takes', () async {
      logSays([first, await newKey()]);
      await set(x, {'signer_id': vault.userId});
      Future<void> at(int version) async {
        final payload = crypto.encryptEntryPayload(
          {'name': 'x'},
          {'fields': []},
          await raw(first),
          first,
          x,
          version,
        );
        await set(x, {
          'payload': payload,
          'version': version,
          'payload_hash': crypto.sha256Hex(payload),
        });
      }

      await at(maxObjectVersion);
      await left({x});
      await at(maxObjectVersion - 1);
      expect(await resealed(), contains(x));
    });

    test('over the size the server takes', () async {
      logSays([first, await newKey()]);
      final payload = crypto.encryptEntryPayload(
        {'name': 'x'},
        {'fields': [], 'note': 'n' * maxObjectPayloadBytes},
        await raw(first),
        first,
        x,
        1,
      );
      await set(x, {'payload': payload, 'signer_id': vault.userId});
      await left({x});
    });

    test('one the server has another copy of', () async {
      logSays([first, await newKey()]);
      final database = await db.database;
      final held = await row(x);
      Future<void> refused(String id, Object? copy) =>
          db.setSetting(refusedCopiesSetting, jsonEncode({id: copy}));
      // A conflict held aside (left by a push that crossed a pull).
      await db.holdServerCopyAside(held, localVersion: 1);
      await left({x});
      await database.delete('sync_conflicts');
      // A newer copy the log refused, or another one of the same version.
      await refused(x, [2, 'ff' * 32]);
      await left({x});
      await refused(x, [1, 'ff' * 32]);
      await left({x});
      // Kept over the server's by the last full resync.
      await noteKeptThroughResync(database, [held]);
      await refused(x, [0, 'ff' * 32]);
      await left({x});
      await db.deleteSetting(refusedCopiesSetting);
      await left({x});
      await db.deleteSetting(keptThroughResyncSetting);
      // One that waits for its signer; one the full list left out.
      await db.setSetting(retiredKeyHeldSetting, jsonEncode({x: {}}));
      await left({x});
      await db.deleteSetting(retiredKeyHeldSetting);
      await db.setSetting(notServedSetting, jsonEncode([x]));
      await left({x});
    });

    test('below a folder the server has another copy of', () async {
      logSays([first, await newKey()]);
      Future<void> refused(String hash) => db.setSetting(
        refusedCopiesSetting,
        jsonEncode({
          fin: [1, hash],
        }),
      );
      await refused('ff' * 32);
      await left({fin, sub, x, y});
      await refused((await row(fin))['payload_hash'] as String);
      expect(await resealed(), {fin, sub, x, y});
    });
  });

  test('its own copy refused after a full resync is the server\'s', () async {
    logSays([first, await newKey()]);
    final database = await db.database;
    final held = await row(x), folder = await row(sub);
    await noteKeptThroughResync(database, [held, folder]);
    await db.setSetting(
      refusedCopiesSetting,
      jsonEncode({
        x: [1, held['payload_hash']],
        sub: [1, folder['payload_hash']],
      }),
    );
    expect(await resealed(), {fin, sub, x, y});
  });

  test('an older refused copy it was sent over does not matter', () async {
    logSays([first, await newKey()]);
    await db.setSetting(
      refusedCopiesSetting,
      jsonEncode({
        x: [0, 'ff' * 32],
      }),
    );
    expect(await resealed(), contains(x));
  });

  test(
    'it gives way to any copy sent meanwhile, also re-keyed again',
    () async {
      final second = await newKey(), current = await newKey();
      logSays([first, second]);
      expect(await resealed(), contains(x));
      logSays([first, second, current]);
      expect(await resealed(), contains(x));
      expect((await row(x))['version'], 2);
      expect(
        crypto.entryPayloadDekId((await row(x))['payload'] as Uint8List),
        current,
      );
      expect(await pulled(await served(x, 2, current)), isEmpty);
      expect((await row(x))['signer_id'], other);
      expect((await row(x))['queued'], isNot(1));
      expect(await db.getSyncConflicts(), isEmpty);
      // The next change of x here is the user's.
      final mine = await served(x, 3, current, value: 'mine');
      await db.upsertObject(
        id: x,
        objectType: 'entry',
        payload: mine['payload']! as Uint8List,
        parentRef: fin,
        version: 3,
        payloadHash: mine['payload_hash']! as String,
        clientSignature: Uint8List(64),
        queued: true,
      );
      expect((await pulled(await served(x, 4, current))).single['id'], x);
    },
  );

  test('refused by the server, it is the copy it was made of again', () async {
    logSays([first, await newKey()]);
    final before = await row(x);
    expect(await db.withdrawKeyOnly(x), isFalse, reason: 'nothing queued');
    expect(await resealed(), contains(x));
    expect(await db.withdrawKeyOnly(x), isTrue);
    expect(await row(x), before);
    expect(await db.withdrawKeyOnly('unknown'), isFalse);
    expect(await resealed(), contains(x));
    expect((await row(x))['version'], 2);
  });

  test(
    'waiting to be sent, it is taken back when it may no longer go',
    () async {
      final keys = [first, await newKey()];
      logSays(keys);
      final before = await row(x);
      expect(await resealed(), {fin, sub, x, y});
      logSays(keys, role: 'member', level: 'read');
      expect(await resealed(), isEmpty);
      expect(await row(x), before);
      logSays(keys, role: 'member');
      expect(await resealed(), {fin, sub, x, y});
      // The copy another device sent, which the pull refused.
      await db.setSetting(
        refusedCopiesSetting,
        jsonEncode({
          x: [2, 'ff' * 32],
        }),
      );
      expect(await resealed(), {fin, sub, y});
      expect(await row(x), before);
    },
  );

  test('a row another write replaced meanwhile stays', () async {
    logSays([first, await newKey()]);
    await set(fin, {'commit_seq': 1});
    await set(x, {'commit_seq': 2});
    await (await db.database).execute(
      'CREATE TRIGGER meanwhile AFTER INSERT ON vault_objects '
      "WHEN NEW.id = '$fin' BEGIN "
      "UPDATE vault_objects SET version = 5 WHERE id = '$x'; END",
    );
    expect(await resealed(), isNot(contains(x)));
    expect((await row(x))['version'], 5);
  });

  test('an edit or a delete after it is the user\'s', () async {
    final current = await newKey();
    logSays([first, current]);
    expect(await resealed(), {fin, sub, x, y});
    vault.teamLog = null; // (its founder is not confirmed here)
    await vault.reloadData();
    await vault.updateEntry(entryId: x, fields: password('mine'));
    await vault.deleteEntry(y);
    for (final id in [x, y]) {
      expect(await db.withdrawKeyOnly(id), isFalse);
      final conflict = await pulled(await served(id, 2, current));
      expect(conflict.single['id'], id);
    }
    expect((await row(y))['is_deleted'], 1);
    // Nor is what was never sent ever taken back.
    final fresh = (await vault.createEntry(
      parentRef: fin,
      name: 'fresh',
      fields: password('new'),
    )).id;
    logSays([first, current], role: 'member', level: 'read');
    expect(await resealed(), contains(fresh));
  });
}
