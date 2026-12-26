// I8 (plan D4 (2)), phone: which key an unsent delete goes out under. It takes
// the item's contents along, the user's own unsent edit among them; it was
// never sealed again, so it left under the key a removed member holds. The
// desktop's rule (vault/misplaced.py newest_held, sync_rekey's re-seal): the
// team folder's current key; where that is not held here, the newest one this
// phone opens once the item is in another folder, and none in its own (R18-H3).
// The whole way, with a server: tests/test_r13_phone_unsent_delete_rekey.py.

import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/models/vault_models.dart';
import 'package:sezam_mobile/services/crypto_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/team_log.dart';
import 'package:sezam_mobile/services/team_log_client.dart';
import 'package:sezam_mobile/services/vault_service.dart';
import 'package:sodium/sodium_sumo.dart';

import 'support/real_server_phone.dart';

/// A key of the folder this phone does not hold.
const newest = '01JD0000000000000000000009';

void main() {
  final db = DatabaseService();
  final vault = VaultService();
  final crypto = CryptoService();
  late Directory dir;
  late String fin, sub, ops, y, first;

  List<EntryField> password(String value) => [
    EntryField(key: 'password', value: value, sensitive: true),
  ];

  setUp(() async {
    dir = await Directory.systemTemp.createTemp('sezam_i8_');
    await setUpPhone(dir.path);
    initPhoneCrypto();
    await vault.createVault('correct horse battery');
    final root = vault.rootNodeId!;
    fin = (await vault.createNode(name: 'Fin', parentRef: root)).id;
    sub = (await vault.createNode(name: 'Sub', parentRef: fin)).id;
    ops = (await vault.createNode(name: 'Ops', parentRef: root)).id;
    y = (await vault.createEntry(
      parentRef: sub,
      name: 'y',
      fields: password('old'),
    )).id;
    first = crypto.entryPayloadDekId(await _payload(db, y));
  });

  tearDown(() async {
    vault.lock();
    await db.close();
    await dir.delete(recursive: true);
  });

  /// A key of its own this phone holds.
  Future<String> newKey() async {
    final before = {
      for (final row in await db.getObjectsByType('dek')) row['id'],
    };
    await vault.createRootDEK();
    return (await db.getObjectsByType(
          'dek',
        )).singleWhere((row) => !before.contains(row['id']))['id']
        as String;
  }

  /// The log of a team whose folder Fin has had [keys], the last one current.
  void logSays(List<String> keys) {
    final me = vault.userId!;
    final team = TeamState()..genesisHash = 'ab' * 32;
    team.members[me] = TeamMember('11' * 32, '22' * 32, 'admin', true);
    team.access[fin] = {me: 'write'};
    team.folders[fin] = [
      for (final key in keys) [key, me],
    ];
    for (var i = 0; i < keys.length; i++) {
      team.dekIndex[keys[i]] = [fin, i];
    }
    vault.teamLog = LocalTeamLog(const [], team);
  }

  Future<void> moved(String id, String parent) async =>
      (await db.database).update(
        'vault_objects',
        {'parent_ref': parent},
        where: 'id = ?',
        whereArgs: [id],
      );

  Future<Uint8List> raw(String key) async => crypto.unwrapDEK(
    (await db.getObject(key))!['payload'] as Uint8List,
    vault.currentKek!,
    key,
  );

  Future<void> editedThenDeleted() async {
    await vault.updateEntry(entryId: y, fields: password('mine'));
    await vault.deleteEntry(y);
  }

  /// The delete of y is sealed with [key] at its own version, and is y whole.
  Future<void> expectUnder(String key) async {
    final row = (await db.getObject(y))!;
    final payload = row['payload'] as Uint8List;
    expect(row['is_deleted'], 1);
    expect(row['queued'], 1);
    expect(row['payload_hash'], crypto.sha256Hex(payload));
    final (meta, data) = crypto.decryptEntryParts(
      payload,
      y,
      row['version'] as int,
      {key: await raw(key)},
    );
    expect(meta['name'], 'y');
    expect((data['fields'] as List).single['value'], 'mine');
    expect(
      crypto.verifyDetached(
        signature: row['client_signature'] as Uint8List,
        message: crypto.buildSyncSignatureData(
          id: y,
          objectType: 'entry',
          parentRef: row['parent_ref'] as String?,
          targetUserId: null,
          isDeleted: 1,
          version: row['version'] as int,
          payloadHashHex: row['payload_hash'] as String,
        ),
        publicKey: vault.signingPublicKey!,
      ),
      isTrue,
    );
  }

  test('an unsent delete goes under the folder\'s current key, once', () async {
    await editedThenDeleted();
    await vault.deleteNode(sub);
    final before = (await db.getObject(y))!;
    final current = await newKey();
    logSays([first, current]);
    await vault.resealUnsentOnCurrentKeys();
    await expectUnder(current);
    final after = (await db.getObject(y))!;
    for (final column in [
      'version',
      'base_version',
      'base_hash',
      'parent_ref',
    ]) {
      expect(after[column], before[column], reason: column);
    }
    expect(
      (after['payload'] as Uint8List).length,
      (before['payload'] as Uint8List).length,
      reason: 'a payload the server takes stays one',
    );
    final folder = (await db.getObject(sub))!;
    expect(folder['is_deleted'], 1);
    expect(
      crypto.decryptEnvelope(
        folder['payload'] as Uint8List,
        sub,
        folder['version'] as int,
        {current: await raw(current)},
        expectedBlobKind: BlobKind.nodeMeta,
      )['name'],
      'Sub',
    );
    await vault.resealUnsentOnCurrentKeys();
    expect((await db.getObject(y))!['payload'], after['payload']);
  });

  test(
    'also when others raised its version; not one it does not open',
    () async {
      await editedThenDeleted();
      final current = await newKey();
      logSays([first, current]);
      final at = (await db.getObject(y))!['version'] as int;
      Future<void> version(int version) async => (await db.database).update(
        'vault_objects',
        {'version': version},
        where: 'id = ?',
        whereArgs: [y],
      );
      await version(at + 300);
      final before = await _payload(db, y);
      await vault.resealUnsentOnCurrentKeys();
      expect(await _payload(db, y), before);
      expect((await db.getDirtyObjects()).map((row) => row['id']), contains(y));
      await version(at + 7); // "keep mine" over a newer server copy
      await vault.resealUnsentOnCurrentKeys();
      await expectUnder(current);
    },
  );

  test('without the current key: in its own folder it stays', () async {
    await editedThenDeleted();
    await vault.deleteNode(sub);
    await vault.deleteNode(fin); // under the key of its own
    final second = await newKey();
    logSays([first, second, newest]);
    final before = [
      for (final id in [y, sub, fin]) await _payload(db, id),
    ];
    await vault.resealUnsentOnCurrentKeys();
    expect([
      for (final id in [y, sub, fin]) await _payload(db, id),
    ], before);
  });

  test(
    'without the current key: moved, it takes the newest key held',
    () async {
      await editedThenDeleted();
      final live = (await vault.createEntry(
        parentRef: sub,
        name: 'live',
        fields: password('waits'),
      )).id;
      await moved(sub, ops);
      final before = [await _payload(db, y), await _payload(db, live)];
      logSays([first, newest]);
      await vault.resealUnsentOnCurrentKeys();
      expect(await _payload(db, y), before[0], reason: 'none held');

      final second = await newKey(), third = await newKey();
      logSays([first, second, third, newest]);
      await vault.resealUnsentOnCurrentKeys();
      await expectUnder(third);
      // An edit waits for the current key, as before.
      expect(await _payload(db, live), before[1]);
    },
  );

  test('no key out of an envelope of a replaced one', () async {
    await editedThenDeleted();
    await moved(sub, ops);
    // Mallory, a member, sends "the key" the first re-key made, with the
    // server's help: only the current key's envelopes are judged by the log.
    const second = '01JD0000000000000000000002', mallory = 'mallory';
    final signing = crypto.generateSigningKeypair();
    final box = crypto.generateEncryptionKeypair();
    const me = '01JM0000000000000000000001';
    vault.bindRegisteredAccount(me, 'local');
    logSays([first, second, newest]);
    vault.teamLog!.team.members[mallory] = TeamMember(
      TeamLog.toHex(signing.pk),
      TeamLog.toHex(box.pk),
      'member',
      true,
    );
    final sodium = await SodiumSumoInit.init2(
      () => DynamicLibrary.open(hostLibsodium()),
    );
    final nonce = sodium.randombytes.buf(24);
    final payload = Uint8List.fromList([
      ...nonce,
      ...sodium.crypto.box.easy(
        message: Uint8List(32), // a key she knows
        nonce: nonce,
        publicKey: vault.encryptionPublicKey!,
        secretKey: SecureKey.fromList(sodium, box.sk),
      ),
    ]);
    const id = '01JE0000000000000000000001';
    await (await db.database).insert('vault_objects', {
      'id': id,
      'object_type': 'envelope',
      'payload': payload,
      'parent_ref': second,
      'target_user_id': me,
      'signer_id': mallory,
      'version': 1,
      'is_deleted': 0,
      'client_signature': crypto.signSyncObject(
        id: id,
        objectType: 'envelope',
        parentRef: second,
        targetUserId: me,
        isDeleted: 0,
        version: 1,
        payloadHashHex: crypto.sha256Hex(payload),
        signingSecretKey: signing.sk,
      ),
    });
    final before = await _payload(db, y);
    await vault.resealUnsentOnCurrentKeys();
    expect(await _payload(db, y), before);
  });
}

Future<Uint8List> _payload(DatabaseService db, String id) async =>
    (await db.getObject(id))!['payload'] as Uint8List;
