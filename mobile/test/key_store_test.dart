// R1 on the phone (plan 3.7 / WP10, review C11): the append-only key store
// (lib/services/key_store.dart), without a server. The real-server case
// (a team key through an envelope the server lost, a full resync, a
// password change) is mobile/test/r13_phone_key_store_test.dart.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/models/vault_models.dart';
import 'package:sezam_mobile/services/crypto_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/key_store.dart';
import 'package:sezam_mobile/services/sync_core.dart';
import 'package:sezam_mobile/services/vault_service.dart';
import 'package:sqflite_common_ffi/sqflite_ffi.dart';

import 'support/real_server_phone.dart';

bool _noLog(Map<String, Object?> _) => false;

void main() {
  late Directory appDir;
  final crypto = CryptoService();

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_key_store_');
    await setUpPhone(appDir.path);
    initPhoneCrypto();
  });

  tearDownAll(() async {
    VaultService().lock();
    await DatabaseService().close();
    await appDir.delete(recursive: true);
  });

  Future<Database> freshDb() async {
    VaultService().lock();
    await DatabaseService().close();
    await databaseFactory.deleteDatabase(await DatabaseService.vaultDbPath());
    return DatabaseService().database;
  }

  Uint8List bytes(int b) => Uint8List(32)..fillRange(0, 32, b);

  Future<String> keep(
    Database db,
    String id,
    Uint8List raw, {
    Uint8List? kek,
    String source = 'kek',
    KeyBinding? binding,
    bool Function(Map<String, Object?>) matchesLog = _noLog,
  }) => keepKey(
    db,
    crypto: crypto,
    kek: kek ?? bytes(1),
    kekId: 'KEK1',
    dekId: id,
    raw: raw,
    source: source,
    binding: binding,
    matchesLog: matchesLog,
  );

  test('append-only: a kept id is never overwritten nor deleted', () async {
    final db = await freshDb();
    expect(await keep(db, 'D1', bytes(7)), 'kept');
    expect(await keep(db, 'D1', bytes(7)), 'same');
    final first = (await keptRows(db, 'D1')).single;

    // Other bytes under the same id: a second row; the first stays as it was.
    expect(await keep(db, 'D1', bytes(8)), 'conflict');
    final rows = await keptRows(db, 'D1');
    expect(rows, hasLength(2));
    expect(rows.first, first);
    expect(rows.last['conflict_of'], first['slot']);
    expect(openKept(crypto, bytes(1), rows.first), bytes(7));
    expect(openKept(crypto, bytes(1), rows.last), bytes(8));
    expect(
      jsonDecode(
        (await db.query(
              'settings',
              where: 'key = ?',
              whereArgs: [keyStoreConflictsSetting],
            )).single['value']!
            as String,
      ),
      contains('D1'),
    );

    for (final sql in [
      'DELETE FROM key_store',
      "UPDATE key_store SET wrapped = x'00'",
      "UPDATE key_store SET kek_id = 'KEK2'",
      "UPDATE key_store SET team_genesis = 'G'",
      "UPDATE key_store SET source = 'import'",
      'UPDATE key_store SET kept_at = kept_at + 1',
    ]) {
      await expectLater(db.execute(sql), throwsA(anything), reason: sql);
    }
    Future<void> insert(Map<String, Object?> row, String why) => expectLater(
      db.insert('key_store', row, conflictAlgorithm: ConflictAlgorithm.replace),
      throwsA(anything),
      reason: why,
    );
    await insert({...first, 'key_mac': 'f' * 64}, 'the same slot');
    await insert({
      ...first,
      'slot': null,
      'key_mac': 'e' * 64,
    }, 'a second first row under D1');
    await insert({
      ...first,
      'slot': null,
      'key_mac': first['key_mac'],
      'conflict_of': first['slot'],
    }, 'the same key again');
    await insert({
      ...first,
      'slot': null,
      'id': 'D9',
      'key_mac': 'd' * 64,
      'conflict_of': first['slot'],
    }, 'a conflict_of naming another id');
    expect((await keptRows(db, 'D1')).first, first);
  });

  test('C7: a newcomer is quarantined when a kept row matches the log; the '
      'core decides each use (INV-9, D3)', () async {
    final db = await freshDb();
    const honest = (genesis: 'G', folder: 'F', author: 'ADMIN');
    const fork = (genesis: 'G', folder: 'F', author: 'FORMER');
    Map<String, Object?> named(KeyBinding b, {bool mayUse = true}) => {
      'genesis': b.genesis,
      'folder': b.folder,
      'author': b.author,
      'may_use': mayUse,
    };
    bool matches(Map<String, Object?> entry) =>
        heldKeyUse(entry, named(honest), 'ME')['use'] == 'open';

    expect(
      await keep(
        db,
        'D2',
        bytes(2),
        source: 'envelope',
        binding: honest,
        matchesLog: matches,
      ),
      'kept',
    );
    expect(
      await keep(
        db,
        'D2',
        bytes(3),
        source: 'envelope',
        binding: fork,
        matchesLog: matches,
      ),
      'conflict',
    );
    final rows = await keptRows(db, 'D2');
    expect([for (final r in rows) r['state']], ['held', 'quarantined']);

    Future<Uint8List?> use(Map<String, Object?>? named) => openHeldKey(
      db,
      crypto: crypto,
      kek: bytes(1),
      dekId: 'D2',
      named: named,
      user: 'ME',
    );
    expect(await use(named(honest)), bytes(2));
    // The fork's record: the honest row is inert, the fork's quarantined.
    expect(await use(named(fork)), isNull);
    // D3: the log no longer lets this account hold it (a removed member):
    // the material stays, it opens nothing.
    expect(await use(named(honest, mayUse: false)), isNull);
    expect(await keptRows(db, 'D2'), hasLength(2));
    // A bound key the confirmed log does not name opens nothing either.
    expect(await use(null), isNull);
    // An own key kept before the log named it opens only under its own record.
    expect(await keep(db, 'D3', bytes(4)), 'kept');
    Future<Uint8List?> useD3(Map<String, Object?>? named) => openHeldKey(
      db,
      crypto: crypto,
      kek: bytes(1),
      dekId: 'D3',
      named: named,
      user: 'ME',
    );
    expect(await useD3(null), bytes(4));
    expect(
      await useD3(named((genesis: 'G', folder: 'F', author: 'ME'))),
      bytes(4),
    );
    expect(await useD3(named(honest)), isNull);
  });

  test('INV-9: the phone answers the shared vectors through the core', () {
    final vectors =
        jsonDecode(File('../tests/vectors/key_store.json').readAsStringSync())
            as Map<String, dynamic>;
    final cases = vectors['cases'] as List;
    expect(cases, isNotEmpty);
    for (final c in cases.cast<Map<String, dynamic>>()) {
      expect(
        heldKeyUse(
          Map<String, Object?>.from(c['entry'] as Map),
          c['named'] == null
              ? null
              : Map<String, Object?>.from(c['named'] as Map),
          c['user'] as String,
        ),
        c['expect'],
        reason: c['name'] as String,
      );
    }
    for (final c in (vectors['refused'] as List).cast<Map<String, dynamic>>()) {
      expect(
        () => heldKeyUse(
          Map<String, Object?>.from(c['entry'] as Map),
          c['named'] == null
              ? null
              : Map<String, Object?>.from(c['named'] as Map),
          c['user'] as String,
        ),
        throwsA(isA<SyncCoreRefusal>()),
        reason: c['name'] as String,
      );
    }
  });

  test('D2: a re-wrap moves every row under the new KEK; the old KEK opens '
      'none, a row under another KEK stays as it is', () async {
    final db = await freshDb();
    final oldKek = bytes(1);
    final newKek = bytes(5);
    final otherKek = bytes(6);
    expect(await keep(db, 'D4', bytes(9)), 'kept');
    expect(await keep(db, 'D5', bytes(10), source: 'envelope'), 'kept');
    expect(await keep(db, 'D6', bytes(11), kek: otherKek), 'kept');
    final other = (await keptRows(db, 'D6')).single;

    final moved = await db.transaction(
      (txn) =>
          rewrapKeyStore(txn, crypto: crypto, oldKek: oldKek, newKek: newKek),
    );
    expect(moved, 2);
    for (final (id, raw) in [('D4', bytes(9)), ('D5', bytes(10))]) {
      final row = (await keptRows(db, id)).single;
      expect(openKept(crypto, newKek, row), raw, reason: id);
      expect(openKept(crypto, oldKek, row), isNull, reason: id);
    }
    expect((await keptRows(db, 'D6')).single, other);
    // The permit lives only inside the re-wrap's transaction.
    expect(await db.query('key_store_rewrap'), isEmpty);
    await expectLater(
      db.execute("UPDATE key_store SET wrapped = x'00'"),
      throwsA(anything),
    );
  });

  test('the key of a text typed here is kept with the text, or neither is '
      'stored', () async {
    final db = await freshDb();
    final vault = VaultService();
    await vault.createVault('correct horse battery');
    final own = await vault.createPersonalFolder(name: 'own');
    final item = await vault.createEntry(
      parentRef: own.id,
      name: 'typed',
      fields: const [],
    );
    await vault.reloadData();
    expect(await keptIds(db), {
      vault.nodes[vault.rootNodeId]!.dekId,
      own.dekId,
    });
    final [row] = await keptRows(db, item.dekId!);
    expect(openKept(crypto, vault.currentKek!, row), isNotNull);

    await db.execute(
      'CREATE TRIGGER killed BEFORE INSERT ON key_store '
      "BEGIN SELECT RAISE(ABORT, 'killed'); END",
    );
    final before = await db.query('vault_objects', columns: ['id']);
    await expectLater(
      vault.createPersonalFolder(name: 'other'),
      throwsA(isA<DatabaseException>()),
    );
    final made = [
      for (final row in await db.query('vault_objects'))
        if (!before.any((b) => b['id'] == row['id'])) row['object_type'],
    ];
    expect(made, ['dek'], reason: 'no folder without its key');
  });

  test('a text stored without its key (the phone locked itself meanwhile) has '
      'it kept at the next unlock', () async {
    final db = await freshDb();
    final vault = VaultService();
    await vault.createVault('correct horse battery');
    final own = await vault.createPersonalFolder(name: 'own');
    for (final row in await db.query(
      'sqlite_master',
      columns: ['name'],
      where: "type = 'trigger' AND tbl_name = 'key_store'",
    )) {
      await db.execute('DROP TRIGGER ${row['name']}');
    }
    await db.delete('key_store', where: 'id = ?', whereArgs: [own.dekId]);
    await vault.reloadData();
    expect(await keptIds(db), contains(own.dekId));
  });

  test('a full resync keeps the keys the mirror opened; the vault reads '
      'through them', () async {
    await freshDb();
    final vault = VaultService();
    await vault.createVault('correct horse battery');
    final root = vault.rootNodeId!;
    await vault.createEntry(
      parentRef: root,
      name: 'kept',
      fields: const [EntryField(key: 'password', value: 'k1', sensitive: true)],
    );
    // A key made and not used yet (the vault's audit key): kept here.
    expect(await vault.keepAllOpenable(), greaterThanOrEqualTo(1));
    expect(await vault.keepAllOpenable(), 0, reason: 'nothing kept twice');

    // The server's state, without the key rows (it lost them): the mirror
    // is replaced, the kept keys stay.
    final db = DatabaseService();
    final served = [
      for (final row in await db.getAllObjects())
        if (row['object_type'] != 'dek')
          {
            for (final e in row.entries)
              if (e.key != 'queued') e.key: e.value,
          },
    ];
    await db.replaceSnapshotAndCommitCheckpoint(
      objects: served,
      seq: 1,
      checkpointKey: 'sync_checkpoint:test',
      encryptedCheckpoint: 'x',
    );
    expect(await db.getObjectsByType('dek'), isEmpty);
    await vault.reloadData();
    expect(passwords(vault), {'kept': 'k1'});
    expect(vault.nodes.keys, contains(root));
  });
}
