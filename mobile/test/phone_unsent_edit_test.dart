// Package 3.2, the phone: what is typed here and not sent yet. One place
// gives it number, key and signature (VaultService.rowsToSend), only a pull
// ends it or moves what it builds on, and a question about nothing the user
// typed ends by itself (the second pass). Here each rule with its cases; the
// whole way with a server: tests/test_phone_unsent_edit.py.

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/models/vault_models.dart';
import 'package:sezam_mobile/services/below_refused.dart';
import 'package:sezam_mobile/services/crypto_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/key_store.dart';
import 'package:sezam_mobile/services/queued_base.dart';
import 'package:sezam_mobile/services/sync_limits.dart';
import 'package:sezam_mobile/services/sync_service.dart'
    show
        PullConflict,
        PullResult,
        confirmedStateObject,
        countedState,
        notServedSetting,
        notServedWarning,
        retiredKeyHeldSetting,
        retiredKeyHeldWarning;
import 'package:sezam_mobile/services/team_log.dart';
import 'package:sezam_mobile/services/team_log_client.dart';
import 'package:sezam_mobile/services/vault_service.dart';
import 'package:sezam_mobile/services/write_authority.dart';
import 'package:sezam_mobile/widgets/push_told.dart';

import 'support/push_only_phone.dart';
import 'support/real_server_phone.dart';

/// A key of Fin this phone does not hold.
const newest = '01JD0000000000000000000009';
const me = '01JM0000000000000000000001';
const bob = '01JB0000000000000000000002';

typedef Content = Map<String, Object?>;

void main() {
  final db = DatabaseService();
  final vault = VaultService();
  final crypto = CryptoService();
  late Directory dir;
  late String root, fin, sub, mine, x, y, first, second;
  final log = <Map<String, dynamic>>[];

  List<EntryField> password(String value) => [
    EntryField(key: 'password', value: value, sensitive: true),
  ];

  Future<Map<String, dynamic>> row(String id) async =>
      (await db.getObject(id))!;

  Future<void> set(String id, Map<String, Object?> values) async =>
      (await db.database).update(
        'vault_objects',
        values,
        where: 'id = ?',
        whereArgs: [id],
      );

  Future<Uint8List> raw(String key) async => crypto.unwrapDEK(
    (await row(key))['payload'] as Uint8List,
    vault.currentKek!,
    key,
  );

  /// This account, the admin, writes [records] to the team log.
  Future<void> logs(List<(String, Map<String, Object?>)> records) async {
    final reader = TeamLog(vault.verifyEd25519);
    for (final (kind, data) in records) {
      final body = log.isEmpty
          ? {
              'v': 2,
              'seq': 0,
              'prev': '0' * 64,
              'type': kind,
              'author': me,
              'data': data,
            }
          : TeamLog.nextBody(reader.replay(log), kind, me, data);
      log.add(
        TeamLog.signRecord(
          body,
          (m) => crypto.signChallenge(m, vault.signingSecretKey!),
        ),
      );
    }
    final team = reader.replay(log);
    await confirmTeamGenesis(me, team.genesisHash);
    await db.setSetting(teamLogRecordsSetting, jsonEncode(log));
    await vault.reloadData();
    expect(vault.teamLogRefusal, isNull);
    expect(vault.teamLog!.team.headSeq, log.length - 1);
  }

  (String, Map<String, Object?>) access(String folder, String level) =>
      ('access.set', {'folder': folder, 'level': level, 'user_id': bob});

  /// [folder] gets the key [key] in the log.
  Future<void> keyed(String folder, String key) {
    final had = vault.teamLog!.team.folders[folder] ?? const [];
    return logs([
      (
        'folder.key',
        {
          'folder': folder,
          'dek_id': key,
          'gen': had.length,
          'prev_dek_id': had.isEmpty ? null : had.last.first,
        },
      ),
      if (had.isEmpty) access(folder, 'write'),
    ]);
  }

  Future<String> newKey() async {
    final before = {
      for (final row in await db.getObjectsByType('dek')) row['id'],
    };
    await vault.createRootDEK();
    await allArrived();
    return (await db.getObjectsByType(
          'dek',
        )).singleWhere((row) => !before.contains(row['id']))['id']
        as String;
  }

  /// All that [row] says, opened with the key [key] of this phone.
  Future<Content> says(Map<String, dynamic> row, String key) async {
    final deks = {key: await raw(key)};
    final payload = row['payload'] as Uint8List;
    final id = row['id'] as String, version = row['version'] as int;
    if (row['object_type'] == 'node') {
      return crypto.decryptEnvelope(
        payload,
        id,
        version,
        deks,
        expectedBlobKind: BlobKind.nodeMeta,
      );
    }
    final (meta, data) = crypto.decryptEntryParts(payload, id, version, deks);
    return {...meta, ...data};
  }

  Future<Uint8List> sealed(
    String id,
    int version,
    String key,
    Content said,
  ) async => crypto.encryptEntryPayload(
    {
      for (final e in said.entries)
        if (e.key != 'fields') e.key: e.value,
    },
    {'fields': said['fields']},
    await raw(key),
    key,
    id,
    version,
  );

  /// A pull brings [signer]'s copy of the item [id]; the open questions then.
  Future<Set<Object?>> pulls(
    String id,
    int version,
    String key,
    Content said, {
    String signer = bob,
    String? parent,
    int deleted = 0,
    String policy = 'owner_only',
    Uint8List? payload,
  }) async {
    final bytes = payload ?? await sealed(id, version, key, said);
    await db.applyPullAndCommitCheckpoint(
      objects: [
        {
          'id': id,
          'object_type': 'entry',
          'payload': bytes,
          'owner_id': vault.userId,
          'signer_id': signer,
          'parent_ref': parent ?? fin,
          'target_user_id': null,
          'version': version,
          'commit_seq': 9,
          'is_deleted': deleted,
          'payload_hash': crypto.sha256Hex(bytes),
          'client_signature': Uint8List(64),
          'modified_at': 1,
          'write_policy': policy,
          'access_level': null,
        },
      ],
      seq: 9,
      checkpointKey: 'sync_checkpoint:test',
      encryptedCheckpoint: 'x',
      userId: vault.userId,
    );
    return {for (final c in await db.getSyncConflictShadows()) c['object_id']};
  }

  /// Unlocks the vault as it is unlocked now.
  Future<void> Function() unlocks() {
    final kek = Uint8List.fromList(vault.currentKek!);
    final signing = Uint8List.fromList(vault.signingSecretKey!);
    final encryption = vault.encryptionPublicKey!;
    final public = vault.signingPublicKey!;
    return () => vault.unlock(
      kek: Uint8List.fromList(kek),
      userId: me,
      signingSecretKey: Uint8List.fromList(signing),
      signingPublicKey: public,
      encryptionPublicKey: encryption,
    );
  }

  /// What the second pass left open.
  Future<Set<Object?>> asked() async {
    await vault.reloadData();
    return {for (final c in await db.getSyncConflictShadows()) c['object_id']};
  }

  /// What goes out of [id], or why it stays.
  Future<Object?> goes(String id) async {
    final (going: going, stays: stays) = await vault.rowsToSend();
    for (final (_, form) in going) {
      if (form['id'] == id) return form;
    }
    return stays[id];
  }

  Future<Map<String, dynamic>> goesOut(String id) async {
    final form = await goes(id);
    expect(form, isA<Map>(), reason: '$form');
    return form! as Map<String, dynamic>;
  }

  Future<List<Map<String, Object?>>> everything() async {
    final database = await db.database;
    return [
      for (final table in ['vault_objects', 'outbox', 'sync_conflicts'])
        ...await database.query(table),
      ...await database.query(
        'settings',
        where: 'key LIKE ?',
        whereArgs: ['$queuedBasePrefix%'],
      ),
    ];
  }

  setUp(() async {
    dir = await Directory.systemTemp.createTemp('sezam_unsent_');
    await setUpPhone(dir.path);
    initPhoneCrypto();
    await vault.createVault('correct horse battery');
    vault.bindRegisteredAccount(me, 'local');
    await (await db.database).update('vault_objects', {'owner_id': me});
    root = vault.rootNodeId!;
    Future<String> item(String name, String parent) async =>
        (await vault.createEntry(
          parentRef: parent,
          name: name,
          fields: password('old'),
        )).id;
    mine = (await vault.createPersonalFolder(name: 'Mine')).id;
    y = await item('y', mine);
    fin = (await vault.createNode(name: 'Fin', parentRef: root)).id;
    await allArrived();
    first = await newKey();
    second = await newKey();
    await set(fin, {
      'payload': crypto.encryptEnvelope(
        {'name': 'Fin'},
        await raw(first),
        first,
        fin,
        1,
        BlobKind.nodeMeta,
      ),
    });
    log.clear();
    final keys = crypto.generateSigningKeypair();
    await logs([
      (
        'genesis',
        {
          'org': '01JG0000000000000000000001',
          'user_id': me,
          'signing_pk': TeamLog.toHex(vault.signingPublicKey!),
          'encryption_pk': TeamLog.toHex(vault.encryptionPublicKey!),
        },
      ),
      (
        'member.add',
        {
          'user_id': bob,
          'role': 'member',
          'signing_pk': TeamLog.toHex(keys.pk),
          'encryption_pk': 'ab' * 32,
        },
      ),
    ]);
    await keyed(fin, first);
    sub = (await vault.createNode(name: 'Sub', parentRef: fin)).id;
    x = await item('x', fin);
    expect(vault.entries[x]?.dekId, first);
    await allArrived();
    await vault.keepAllOpenable();
  });

  tearDown(() async {
    vault.lock();
    await db.close();
    await dir.delete(recursive: true);
  });

  // ── The second pass ──

  group('a question about nothing the user typed ends:', () {
    late Content old, typed;
    setUp(() async {
      old = await says(await row(x), first);
      await vault.updateEntry(entryId: x, fields: password('mine'));
      typed = await says(await row(x), first);
      await keyed(fin, second);
    });

    test('their copy says the same as mine: it has arrived', () async {
      expect(await pulls(x, 3, second, typed), {x});
      expect(await asked(), isEmpty);
      final now = await row(x);
      expect([now['queued'], now['version'], now['base_version']], [0, 3, 3]);
      expect(vault.entries[x]?.fields.single.value, 'mine');
    });

    test('their copy says what mine was made on: mine builds on it, and goes '
        'out on top of it under the current key', () async {
      expect(await pulls(x, 2, second, old), {x});
      expect(await asked(), isEmpty);
      final now = await row(x);
      final theirs = await sealed(x, 2, second, old);
      expect([now['queued'], now['base_version']], [1, 2]);
      expect((await madeFrom(await db.database, now))?['version'], 2);
      expect(now['base_hash'], isNot(crypto.sha256Hex(theirs)));
      final form = await goesOut(x);
      expect([form['version'], form['base_version']], [3, 2]);
      expect(await says(form, second), typed);
    });

    test('it runs once after unlocking too', () async {
      final unlock = unlocks();
      expect(await pulls(x, 2, second, old), {x});
      vault.lock();
      await unlock();
      expect(await db.getSyncConflictShadows(), isEmpty);
      expect(vault.entries[x]?.fields.single.value, 'mine');
    });

    test('anything else said is a question', () async {
      Content but(Content said, String key, Object? value) => {
        ...said,
        key: value,
      };
      final field = (old['fields']! as List).single as Map;
      final others = <String, Future<Set<Object?>> Function()>{
        'another value': () => pulls(
          x,
          2,
          second,
          but(old, 'fields', [
            {...field, 'value': 'hers'},
          ]),
        ),
        'something this phone has no name for': () =>
            pulls(x, 2, second, but(old, 'later', 1)),
        'the time of the change': () =>
            pulls(x, 2, second, but(old, 'updated_at', 'another day')),
        'another folder': () => pulls(x, 2, second, old, parent: sub),
        'a delete': () => pulls(x, 2, second, old, deleted: 1),
        'who may edit it': () => pulls(x, 2, second, old, policy: 'acl'),
      };
      for (final MapEntry(key: what, value: pull) in others.entries) {
        expect(await pull(), {x}, reason: what);
        expect(await asked(), {x}, reason: what);
        expect((await row(x))['base_version'], 1, reason: what);
        expect(vault.entries[x]?.fields.single.value, 'mine', reason: what);
        expect(await goes(x), contains('the user chooses'), reason: what);
        await (await db.database).delete('sync_conflicts');
      }
    });

    test('not where their copy is not the newest one seen', () async {
      expect(await pulls(x, 2, second, old), {x});
      Future<void> refused(Object? copy) =>
          db.setSetting(refusedCopiesSetting, jsonEncode({x: copy}));
      // A higher number the log refused; the same number with other bytes.
      await refused([3, 'ff' * 32]);
      expect(await asked(), {x});
      await refused([2, 'ff' * 32]);
      expect(await asked(), {x});
      await db.deleteSetting(refusedCopiesSetting);
      // One that waits for its signer; one the full list left out.
      await db.setSetting(retiredKeyHeldSetting, jsonEncode({x: bob}));
      expect(await asked(), {x});
      await db.deleteSetting(retiredKeyHeldSetting);
      await db.setSetting(notServedSetting, jsonEncode([x]));
      expect(await asked(), {x});
      await db.deleteSetting(notServedSetting);
      expect(await asked(), isEmpty);
    });

    test('not where its writer may not write by today\'s log', () async {
      expect(await pulls(x, 2, second, old), {x});
      await logs([access(fin, 'read')]);
      expect(await asked(), {x});
      await logs([access(fin, 'write')]);
      expect(await asked(), isEmpty);
    });

    test('not where other people read the new key', () async {
      // A private text that turns up under a shared folder's key.
      final before = await row(y);
      final key = crypto.entryPayloadDekId(before['payload'] as Uint8List);
      final private = await says(before, key);
      await vault.updateEntry(entryId: y, fields: password('mine'));
      expect(await pulls(y, 2, second, private, parent: mine, signer: me), {y});
      expect(await asked(), {y});
      expect((await row(y))['base_version'], 1);
      await vault.takeServerVersion(y);
      // The very text of x, under the key of another shared folder.
      final ops = (await vault.createPersonalFolder(name: 'Ops')).id;
      await allArrived();
      final its = vault.nodes[ops]!.dekId!;
      await keyed(ops, its);
      final now = await says(await row(x), second);
      await vault.updateEntry(entryId: x, fields: password('typed on'));
      expect(await pulls(x, 3, its, now, signer: me), {x});
      expect(await asked(), {x});
      expect((await row(x))['base_version'], 2);
    });

    test('nor one whose copy is what the change builds on already', () async {
      final base = (await madeFrom(await db.database, await row(x)))!;
      await db.holdServerCopyAside(base, localVersion: 2);
      expect(await asked(), {x});
    });

    test('nor while the team log is refused', () async {
      await vault.updateEntry(entryId: y, fields: password('mine'));
      final mineNow = await row(y);
      final key = crypto.entryPayloadDekId(mineNow['payload'] as Uint8List);
      final said = await says(mineNow, key);
      expect(await pulls(y, 3, key, said, parent: mine, signer: me), {y});
      await db.setSetting(teamLogRecordsSetting, '[]');
      expect(await asked(), {y});
      expect(vault.teamLogRefusal, isNotNull);
      expect(vault.entries[x]?.fields.single.value, 'mine', reason: 'unsent');
      // Typing goes on, under the key the change lies under.
      await vault.updateEntry(entryId: x, fields: password('typed on'));
      expect(vault.entries[x]?.dekId, first);
      await db.setSetting(teamLogRecordsSetting, jsonEncode(log));
      expect(await asked(), isEmpty);
      expect(vault.entries[x]?.fields.single.value, 'typed on');
    });

    test('a copy that does not open leaves the question, and the vault '
        'opens', () async {
      expect(await pulls(x, 2, second, old), {x});
      final payload = await sealed(x, 2, second, old);
      payload[payload.length - 1] ^= 1;
      await (await db.database).delete('sync_conflicts');
      expect(await pulls(x, 2, second, old, payload: payload), {x});
      expect(await asked(), {x});
      expect(vault.entries[x]?.fields.single.value, 'mine');
    });
  });

  // ── What the pull itself does ──

  test('the pull: a colleague\'s copy of my very bytes is not my push, and '
      'a delete never becomes the base of an edit', () async {
    await vault.updateEntry(entryId: x, fields: password('mine'));
    final (going: going, stays: _) = await vault.rowsToSend();
    expect(await vault.readyToSend(going), {x});
    final sent = await row(x);
    await vault.updateEntry(entryId: x, fields: password('typed on'));
    Future<Set<Object?>> served(String signer, {int deleted = 0}) => pulls(
      x,
      2,
      first,
      const {},
      payload: sent['payload'] as Uint8List,
      signer: signer,
      deleted: deleted,
    );
    expect(await served(bob), {x});
    await (await db.database).delete('sync_conflicts');
    expect(await served(vault.userId!, deleted: 1), {x});
    expect((await row(x))['base_version'], 1);
    // Mine: it is the base now, and takes the question with it.
    expect(await served(vault.userId!), isEmpty);
    final now = await row(x);
    expect([now['queued'], now['base_version']], [1, 2]);
    expect((await madeFrom(await db.database, now))?['version'], 2);
    expect(vault.entries[x]?.fields.single.value, 'typed on');
  });

  test('the copy a change was made on counts only as the copy it builds '
      'on', () async {
    await vault.updateEntry(entryId: x, fields: password('mine'));
    final database = await db.database;
    final now = await row(x);
    expect((await madeFrom(database, now))?['version'], 1);
    expect(await madeFrom(database, {...now, 'base_version': 2}), isNull);
    expect(await madeFrom(database, {...now, 'base_hash': 'ff' * 32}), isNull);
    expect(await madeFrom(database, {...now, 'base_hash': null}), isNull);
  });

  test('the pull: a key this account signed is the one queued here; anybody '
      'else\'s is not', () async {
    final folder = (await vault.createPersonalFolder(name: 'Two')).id;
    final key = await row(vault.nodes[folder]!.dekId!);
    final other = Uint8List.fromList(key['payload'] as List<int>)..last ^= 1;
    Future<int> queued(String signer) async {
      await db.applyPullAndCommitCheckpoint(
        objects: [
          {
            ...{...key}..remove('queued'),
            'payload': other,
            'payload_hash': crypto.sha256Hex(other),
            'commit_seq': 9,
            'signer_id': signer,
          },
        ],
        seq: 9,
        checkpointKey: 'sync_checkpoint:test',
        encryptedCheckpoint: 'x',
        userId: me,
      );
      return (await row(key['id'] as String))['queued'] as int;
    }

    expect(await queued(bob), 1);
    expect((await row(key['id'] as String))['payload'], key['payload']);
    expect(await queued(me), 0);
    expect((await row(key['id'] as String))['payload'], other);
    expect(await db.getSyncConflictShadows(), isEmpty);
  });

  test('the pull: a copy this phone would not show takes the place of nothing '
      'that is mine', () async {
    final free = (await vault.createPersonalFolder(name: 'Free')).id;
    await allArrived();
    await vault.updateEntry(entryId: y, fields: password('mine'));
    await set(y, {'owner_id': bob});
    final held = {
      for (final row in await db.getAllObjects()) row['id'] as String: {...row},
    };
    final team = vault.teamLog!.team;
    Set<String> refused(
      Map<String, dynamic> row, {
      TeamState? by,
      Map<String, Object?> says = const {},
    }) => hiddenOverMine(
      [
        {...row, 'signer_id': bob, ...says},
      ],
      held,
      me,
      team: by,
      teamAdmins: by == null ? null : {me},
    );
    for (final by in [team, null]) {
      expect(refused(held[y]!, by: by), {y}, reason: 'typed here');
      expect(refused(held[free]!, by: by), {free}, reason: 'mine by name');
      expect(refused(held[y]!, by: by, says: {'signer_id': me}), isEmpty);
      final his = held[free]!..['signer_id'] = bob;
      expect(refused(his, by: by), isEmpty, reason: 'his, and not shown');
      his['signer_id'] = me;
      expect(
        refused(his, by: by, says: {'id': newest}),
        isEmpty,
        reason: 'nothing of mine is there',
      );
    }
    // A colleague who may write in Fin moves my item out of it: the log says
    // whether he may, and here it leaves.
    expect(refused(held[x]!, by: team, says: {'parent_ref': free}), isEmpty);
  });

  test('mine goes above a stranger\'s copy with its very bytes, but not past '
      'an open question', () async {
    await vault.updateEntry(entryId: y, fields: password('mine'));
    final had = await row(y);
    final copy = (version: had['version'] as int, hash: had['payload_hash']);
    await noteRefusedCopies(
      await db.database,
      {
        y: [copy.version, copy.hash],
      },
      const {},
      fullResync: false,
    );
    expect(
      await pulls(y, 9, first, const {}, parent: mine, payload: Uint8List(60)),
      {y},
    );
    expect(await asked(), {y});
    expect((await row(y))['base_version'], 1);
    expect(await vault.takeServerVersion(y), isTrue);
  });

  test('the pull: both deleted is no question', () async {
    final old = await says(await row(x), first);
    await vault.deleteEntry(x);
    expect(await pulls(x, 2, first, old, deleted: 1), isEmpty);
    expect((await row(x))['queued'], 0);
  });

  test('the pull: killed within, everything is as before', () async {
    final old = await says(await row(x), first);
    await vault.updateEntry(entryId: x, fields: password('mine'));
    final before = await everything();
    final database = await db.database;
    await database.execute(
      'CREATE TRIGGER killed BEFORE INSERT ON sync_state '
      "BEGIN SELECT RAISE(ABORT, 'killed'); END",
    );
    await expectLater(
      pulls(x, 5, first, {...old, 'name': 'hers'}),
      throwsA(anything),
    );
    await database.execute('DROP TRIGGER killed');
    expect(await everything(), before);
    expect(await pulls(x, 5, first, {...old, 'name': 'hers'}), {x});
  });

  // ── What goes out, and as what ──

  test('killed after choosing: nothing was stored', () async {
    await vault.updateEntry(entryId: x, fields: password('mine'));
    await keyed(fin, second);
    final before = await everything();
    final form = await goesOut(x);
    expect(form['version'], 2);
    expect(await everything(), before);
    // Nor when the row is another one by now, be it under the same number.
    for (final other in [
      {'version': 3},
      {'payload_hash': 'ff' * 32},
      {'is_deleted': 1},
    ]) {
      expect(await db.readyToSend({...await row(x), ...other}, form), isFalse);
    }
    expect(await everything(), before);
  });

  test('a change goes as it lies, or sealed again above its base and all '
      'that was sent', () async {
    await vault.updateEntry(entryId: x, fields: password('mine'));
    final typed = await says(await row(x), first);
    Future<void> sent() async {
      final (going: going, stays: _) = await vault.rowsToSend();
      expect(await vault.readyToSend(going), contains(x));
    }

    // As it lies, also when it goes again.
    final lies = await row(x);
    expect(await goesOut(x), lies);
    await sent();
    expect(await goesOut(x), {...lies, 'signer_id': null});
    // Sent under one number, then the folder got another key: another number.
    await keyed(fin, second);
    final form = await goesOut(x);
    expect(form['version'], 3);
    expect(await says(form, second), typed);
    expect(form['payload_hash'], crypto.sha256Hex(form['payload']));
    expect(form['base_version'], 1);
    await sent();
    expect((await row(x))['version'], 3);
    expect([for (final s in await db.sentVersions(x)) s.version], [2, 3]);
    // Kept over a colleague's copy of the number it was sent under: above that.
    await db.buildOnNamedCopy(x, (version: 3, hash: 'aa' * 32));
    expect((await goesOut(x))['version'], 4);
    // Typed on: above what was sent.
    await vault.updateEntry(entryId: x, name: 'x2');
    expect((await goesOut(x))['version'], 4);
    // On another base with a higher number: above that.
    await db.buildOnNamedCopy(x, (version: 8, hash: 'aa' * 32));
    expect((await goesOut(x))['version'], 9);
    // Signed with another key of this account: signed again.
    await db.buildOnNamedCopy(x, (version: 1, hash: 'aa' * 32));
    await set(x, {'client_signature': Uint8List(64)});
    final signed = await goesOut(x);
    expect(signed['client_signature'], isNot(Uint8List(64)));
    // What says what its base says (a server put back from a backup gets it
    // again) goes as it lies.
    await (await db.database).insert('outbox', {
      'kind': 'write',
      'object_id': y,
    });
    expect(await goesOut(y), await row(y));
    // The last number there is.
    await db.buildOnNamedCopy(x, (version: maxObjectVersion, hash: 'aa' * 32));
    expect(await goes(x), contains('no next number'));
    expect(vault.entries[x]?.name, 'x2');
  });

  test('without the current key it waits, and says who may have it', () async {
    await vault.updateEntry(entryId: x, fields: password('mine'));
    await keyed(fin, newest);
    expect(
      await goes(x),
      allOf(contains('waits for the key of'), contains(bob)),
    );
    // Typing on is not refused for it: under the key the change lies under.
    await vault.updateEntry(entryId: x, fields: password('typed on'));
    expect(vault.entries[x]?.fields.single.value, 'typed on');
    expect(vault.entries[x]?.dekId, first);
    // A new item has no such key: the folder's own refusal, as ever.
    await expectLater(
      vault.createEntry(parentRef: fin, name: 'z', fields: const []),
      throwsA(anything),
    );
    // A file of unsent changes brings the key: it stays from then on, also for
    // what is not in the file.
    await vault.reapplyUnsentChanges(
      const [],
      keys: {
        newest: base64Encode(
          crypto.wrapDEK(
            crypto.generateDEK(),
            newest,
            vault.currentKek!,
            (await db.getSetting('kek_dek_id'))!,
          ),
        ),
      },
    );
    await vault.reloadData();
    expect(
      crypto.entryPayloadDekId((await goesOut(x))['payload'] as Uint8List),
      newest,
    );
  });

  test('a next key that is here and does not open is waited for like one that '
      'is missing', () async {
    final third = await newKey();
    await vault.updateEntry(entryId: x, fields: password('mine'));
    final good = (await row(third))['payload'];
    await set(third, {
      'payload': crypto.wrapDEK(
        crypto.generateDEK(),
        third,
        crypto.generateDEK(),
        (await db.getSetting('kek_dek_id'))!,
      ),
    });
    await keyed(fin, third);
    expect(vault.hasDeadOwnKeys, isTrue);
    expect(vault.doesNotOpen(fin), isFalse, reason: 'its items still open');
    expect(await goes(x), contains('waits for the key of'));
    await vault.updateEntry(entryId: x, fields: password('typed on'));
    expect(vault.entries[x]?.fields.single.value, 'typed on');

    await set(third, {'payload': good});
    await vault.reloadData();
    expect(
      crypto.entryPayloadDekId((await goesOut(x))['payload'] as Uint8List),
      third,
    );
  });

  test('text of another folder, or a private one, never goes where others '
      'read', () async {
    await vault.updateEntry(entryId: x, fields: password('mine'));
    await vault.updateEntry(entryId: y, fields: password('mine'));
    expect(await goes(y), isA<Map>());
    // A shared folder's text in the private tree.
    await set(x, {'parent_ref': mine});
    expect(await goes(x), contains('no place'));
    // Mine is shared now, and has a key of its own: neither y, typed when it
    // was private, nor x of Fin is for who reads there.
    await keyed(mine, newest);
    await keyed(mine, second);
    expect(await goes(y), contains('no place'));
    expect(await goes(x), contains('no place'));
    await set(x, {'parent_ref': fin});
    expect(await goes(x), isA<Map>());
    expect(vault.entries[y]?.fields.single.value, 'mine');
    // Nor is y typed on there, while the folder does not open here.
    await set(mine, {'payload': Uint8List(80)});
    await vault.reloadData();
    await expectLater(
      vault.updateEntry(entryId: y, fields: password('typed on')),
      throwsA(anything),
    );
  });

  test('a folder\'s name goes under the folder\'s own key, where it is '
      'under that', () async {
    final text = {'name': 'Fin'};
    Future<Uint8List> name(String key, int version) async =>
        crypto.encryptEnvelope(
          text,
          await raw(key),
          key,
          fin,
          version,
          BlobKind.nodeMeta,
        );
    await (await db.database).insert('outbox', {
      'kind': 'write',
      'object_id': fin,
    });
    await set(fin, {'version': 2, 'payload': await name(first, 2)});
    await keyed(fin, second);
    expect(await says(await goesOut(fin), second), text);
    // A colleague's copy that says the same is no question there either.
    final hers = await name(second, 3);
    await db.holdServerCopyAside({
      ...{...await row(fin)}..remove('queued'),
      'version': 3,
      'payload': hers,
      'payload_hash': crypto.sha256Hex(hers),
      'signer_id': bob,
    }, localVersion: 2);
    expect(await asked(), isEmpty);
    expect((await row(fin))['queued'], 0);
  });

  test('a delete from an older version, two numbers above its text, goes '
      'under the folder\'s key', () async {
    final text = await says(await row(x), first);
    await set(x, {'is_deleted': 1, 'version': 4});
    await (await db.database).insert('outbox', {
      'kind': 'write',
      'object_id': x,
    });
    await keyed(fin, second);
    final form = await goesOut(x);
    expect([form['is_deleted'], form['version']], [1, 4]);
    expect(await says(form, second), text);
  });

  test('while everything is read again the screens show what was there; a '
      'lock meanwhile leaves nothing', () async {
    await vault.updateEntry(entryId: x, fields: password('mine'));
    // [locks]: after so many looks at it. How many there were.
    Future<int> again({int? locks}) async {
      var busy = true, looks = 0;
      final done = vault
          .reloadData()
          .catchError((Object e) => locks == null ? throw e : null)
          .whenComplete(() => busy = false);
      while (busy) {
        if (looks++ == locks) vault.lock();
        if (vault.isUnlocked) {
          expect(vault.entries[x]?.fields.single.value, 'mine');
          expect(vault.nodes, contains(fin));
        } else {
          expect([vault.entries, vault.nodes], everyElement(isEmpty));
        }
        await Future<void>.delayed(Duration.zero);
      }
      await done;
      return looks;
    }

    final unlock = unlocks();
    final looks = await again();
    for (var locks = 1; locks < looks; locks++) {
      await again(locks: locks);
      if (vault.isUnlocked) continue; // it was done sooner this time
      expect([vault.entries, vault.nodes], everyElement(isEmpty));
      expect([vault.rootNodeId, vault.teamLog], everyElement(isNull));
      await unlock();
    }
  });

  test('a text stored without its key (the phone locked itself meanwhile): the '
      'key is kept once the team log says whose it is', () async {
    final file = await db.database;
    await vault.updateEntry(entryId: x, fields: password('typed'));
    for (final trigger in await file.query(
      'sqlite_master',
      columns: ['name'],
      where: "type = 'trigger' AND tbl_name = 'key_store'",
    )) {
      await file.execute('DROP TRIGGER ${trigger['name']}');
    }
    await file.delete('key_store', where: 'id = ?', whereArgs: [first]);
    final records = (await db.getSetting(teamLogRecordsSetting))!;
    await db.setSetting(teamLogRecordsSetting, '[]');
    await vault.reloadData();
    expect(vault.teamLogRefusal, isNotNull);
    expect(await keptRows(file, first), isEmpty);
    await db.setSetting(teamLogRecordsSetting, records);
    await vault.reloadData();
    // Without that name it would never again open as the folder's key.
    expect(
      [for (final kept in await keptRows(file, first)) kept['team_folder']],
      [fin],
    );
  });

  test('a row that does not open is named, and stays', () async {
    await vault.updateEntry(entryId: x, fields: password('mine'));
    final payload = Uint8List.fromList((await row(x))['payload'] as List<int>);
    payload[payload.length - 1] ^= 1;
    await set(x, {'payload': payload});
    expect(await goes(x), contains('does not open'));
    expect((await row(x))['queued'], 1);
  });

  test('what lies in a new folder that stays waits for it', () async {
    final folder = (await vault.createNode(name: 'New', parentRef: fin)).id;
    final item = (await vault.createEntry(
      parentRef: folder,
      name: 'in New',
      fields: const [],
    )).id;
    final beside = (await vault.createEntry(
      parentRef: fin,
      name: 'beside',
      fields: const [],
    )).id;
    expect(await goes(item), isA<Map>());
    await set(folder, {'payload': Uint8List(80)});
    expect(await goes(folder), isA<String>());
    expect(await goes(item), contains(folder));
    expect(await goes(beside), isA<Map>());
    // Nor what lies in one that comes back out of the trash for it.
    final below = (await vault.createEntry(
      parentRef: sub,
      name: 'in Sub',
      fields: const [],
    )).id;
    final there = await row(sub);
    await set(sub, {'is_deleted': 1});
    Future<void> revive(Uint8List payload) => db.reviveFolder(
      sub,
      payload: payload,
      version: 2,
      payloadHash: crypto.sha256Hex(payload),
      clientSignature: Uint8List(64),
    );
    await revive(Uint8List(80));
    expect(await goes(sub), isA<String>());
    expect(await goes(below), contains(sub));
    await set(sub, {'payload': there['payload']});
  });

  test(
    'a folder\'s key goes with it until a pull has brought the folder',
    () async {
      final folder = (await vault.createPersonalFolder(name: 'Two')).id;
      final key = vault.nodes[folder]!.dekId;
      expect(await vault.keysOfUnsent(), contains(key));
      expect(await goes(key!), isA<Map>());
      await allArrived();
      expect(await vault.keysOfUnsent(), isEmpty);
    },
  );

  // ── "Keep mine" ──

  test('keep mine seals nothing: it needs no key, and is one step', () async {
    final old = await says(await row(x), first);
    await vault.updateEntry(entryId: x, fields: password('mine'));
    final (going: going, stays: _) = await vault.rowsToSend();
    expect(await vault.readyToSend(going), {x});
    final hers = await sealed(x, 4, second, {...old, 'name': 'hers'});
    expect(await pulls(x, 4, second, const {}, payload: hers), {x});
    await keyed(fin, newest);
    final before = await everything();
    expect(await vault.keepLocalChange(x, 3), isFalse, reason: 'not shown');
    final database = await db.database;
    // (A question older versions asked may have no hash of its copy.)
    final [question] = await database.query('sync_conflicts');
    await database.update('sync_conflicts', {'server_row': null});
    expect(await vault.keepLocalChange(x, 4), isFalse);
    await database.update('sync_conflicts', question);
    await database.execute(
      'CREATE TRIGGER killed BEFORE DELETE ON sync_conflicts '
      "BEGIN SELECT RAISE(ABORT, 'killed'); END",
    );
    await expectLater(vault.keepLocalChange(x, 4), throwsA(anything));
    expect(await everything(), before);
    await database.execute('DROP TRIGGER killed');
    final lies = await row(x);
    expect(await vault.keepLocalChange(x, 4), isTrue);
    final now = await row(x);
    expect(now['payload'], lies['payload'], reason: 'sealed by the sender');
    expect([now['queued'], now['base_version']], [1, 4]);
    expect(now['base_hash'], crypto.sha256Hex(hers));
    expect((await madeFrom(database, now))?['payload'], hers);
    expect(await db.getSyncConflictShadows(), isEmpty);
    expect(await goes(x), contains('waits for the key'));
    // Later the key is here.
    await keyed(fin, second);
    final form = await goesOut(x);
    expect([form['version'], form['base_version']], [5, 4]);
    expect((await says(form, second))['name'], 'x');
  });

  test('take theirs is one step too', () async {
    final old = await says(await row(x), first);
    await vault.updateEntry(entryId: x, fields: password('mine'));
    expect(await pulls(x, 4, first, {...old, 'name': 'hers'}), {x});
    final before = await everything();
    final database = await db.database;
    await database.execute(
      'CREATE TRIGGER killed BEFORE DELETE ON sync_conflicts '
      "BEGIN SELECT RAISE(ABORT, 'killed'); END",
    );
    await expectLater(vault.takeServerVersion(x), throwsA(anything));
    expect(await everything(), before);
    await database.execute('DROP TRIGGER killed');
    expect(await vault.takeServerVersion(x), isTrue);
    expect((await row(x))['queued'], 0);
  });

  // ── Deletes ──

  group('a delete', () {
    test('carries what the server has, never what was typed', () async {
      final had = await row(x);
      await vault.updateEntry(entryId: x, fields: password('mine'));
      await vault.deleteEntry(x);
      final now = await row(x);
      expect([now['is_deleted'], now['queued']], [1, 1]);
      expect(now['payload'], had['payload']);
      final form = await goesOut(x);
      expect(form['payload'], had['payload']);
      expect(form['payload_hash'], had['payload_hash']);
      expect(form['parent_ref'], fin);
      expect([form['version'], form['base_version']], [3, 1]);
      // It waits for no key.
      await keyed(fin, newest);
      expect((await goesOut(x))['payload'], had['payload']);
    });

    test('above a copy that is only named here carries what the server had '
        'before it', () async {
      final had = await row(x);
      await vault.updateEntry(entryId: x, fields: password('mine'));
      final typed = await row(x);
      await db.buildOnNamedCopy(x, (version: 5, hash: 'c' * 64));
      await vault.deleteEntry(x);
      expect((await row(x))['payload'], had['payload']);
      // One an older version made, with what was typed.
      await set(x, {
        for (final column in const ['payload', 'payload_hash'])
          column: typed[column],
      });
      final form = await goesOut(x);
      expect(form['payload'], had['payload']);
      expect([form['version'], form['base_version']], [6, 5]);
    });

    test('goes above a stranger\'s of the same number and bytes', () async {
      await vault.deleteEntry(x);
      final now = await row(x);
      final theirs = (version: 2, hash: now['payload_hash'] as String);
      expect(now['version'], theirs.version);
      // The pulls refused his and mine was built on it; then the phone was
      // closed, and they refused another one. It goes above his all the same.
      await db.buildOnNamedCopy(x, theirs);
      final form = await goesOut(x);
      expect(
        [form['is_deleted'], form['version'], form['base_version']],
        [1, 3, 2],
      );
      expect(form['payload'], now['payload']);
    });

    test('kept over a colleague\'s change carries hers', () async {
      final old = await says(await row(x), first);
      await vault.deleteEntry(x);
      final hers = await sealed(x, 2, first, {...old, 'name': 'hers'});
      expect(await pulls(x, 2, first, const {}, payload: hers), {x});
      expect(await goes(x), contains('the user chooses'));
      expect(await vault.keepLocalChange(x, 2), isTrue);
      final form = await goesOut(x);
      expect([form['is_deleted'], form['version']], [1, 3]);
      expect(form['payload'], hers);
    });

    test('of what never left this phone tells the server nothing', () async {
      final folder = await vault.createPersonalFolder(name: 'Never');
      final item = (await vault.createEntry(
        parentRef: folder.id,
        name: 'never',
        fields: const [],
      )).id;
      await vault.deleteEntry(item);
      expect(await db.getObject(item), isNull);
      await vault.deleteNode(folder.id);
      expect(await db.getObject(folder.id), isNull);
      expect(await db.getObject(folder.dekId!), isNull, reason: 'its own key');
      expect(await db.getDirtyObjects(), isEmpty);
      // Not while something lies in the folder.
      final other = await vault.createPersonalFolder(name: 'Never');
      final kept = (await vault.createEntry(
        parentRef: other.id,
        name: 'kept',
        fields: password('mine'),
      )).id;
      await set(other.id, {'is_deleted': 1});
      await vault.rowsToSend();
      expect(await db.getObject(other.dekId!), isNotNull);
      // An older version left both deleted in the queue.
      await set(kept, {'is_deleted': 1, 'version': 2});
      final (going: none, stays: _) = await vault.rowsToSend();
      expect(none, isEmpty);
      expect(await db.getDirtyObjects(), isEmpty);
      // Sent once, the answer lost: the server may have it.
      final sent = (await vault.createEntry(
        parentRef: fin,
        name: 'sent',
        fields: password('mine'),
      )).id;
      final (going: going, stays: _) = await vault.rowsToSend();
      await vault.readyToSend(going);
      await vault.deleteEntry(sent);
      expect((await row(sent))['is_deleted'], 1);
      expect((await goesOut(sent))['version'], 2);
    });
  });

  // ── The screens ──

  test('the sender numbers what an open editor shows: its save is no older '
      'one', () async {
    await vault.updateEntry(entryId: x, fields: password('mine'));
    final opened = vault.entries[x]!;
    Future<void> sent() async {
      final (going: going, stays: _) = await vault.rowsToSend();
      expect(await vault.readyToSend(going), contains(x));
    }

    await sent();
    await keyed(fin, second);
    await sent();
    await vault.reloadData();
    expect(vault.entries[x]!.version, greaterThan(opened.version));
    Future<void> saves(VaultEntry? openedOn) => vault.updateEntry(
      entryId: x,
      fields: password('typed on'),
      expectedVersion: opened.version,
      openedOn: openedOn,
    );
    await expectLater(saves(null), throwsA(isA<StaleEntryEditException>()));
    await saves(opened);
    expect(vault.entries[x]!.fields.single.value, 'typed on');
    // What says something else is another item.
    await expectLater(saves(opened), throwsA(isA<StaleEntryEditException>()));
    expect(
      File('lib/screens/entry_detail_screen.dart').readAsStringSync(),
      contains('openedOn: opened,'),
    );
  });

  test('a screen that only pushes says what the pull at its end has to '
      'say', () {
    PullResult pulled({
      List<PullConflict> conflicts = const [],
      List<String> twice = const [],
      Map<String, String> held = const {},
      List<String> notServed = const [],
    }) => PullResult(
      newObjects: 1,
      maxCommitSeq: 1,
      conflicts: conflicts,
      equivocations: twice,
      heldForRetiredKey: held,
      notServed: notServed,
    );
    expect(pushedText(null), isNull);
    expect(pushedText(pulled()), isNull);
    final all = pushedText(
      pulled(
        conflicts: const [
          PullConflict(
            id: 'x',
            objectType: 'entry',
            localVersion: 2,
            serverVersion: 3,
          ),
        ],
        twice: ['a'],
        held: {'b': bob},
        notServed: ['c'],
      ),
    );
    expect(all, contains('tap Sync to choose'));
    expect(all, contains(equivocationWarning(['a'])));
    expect(all, contains(retiredKeyHeldWarning({'b': bob})));
    expect(all, contains(notServedWarning(1)));
  });

  // ── What else counts an unsent row ──

  test('the state counts an unsent row as the copy it was made on', () async {
    final had = await row(x);
    await vault.updateEntry(entryId: x, fields: password('mine'));
    await vault.deleteEntry(x);
    await set(x, {'parent_ref': sub});
    final database = await db.database;
    final counted = await countedState(database, await row(x));
    expect(counted['version'], had['version']);
    expect(counted['state_payload_hash'], had['payload_hash']);
    expect([counted['parent_ref'], counted['is_deleted']], [fin, 0]);
    // One made on a deleted folder counts as deleted.
    final base = {...had, 'is_deleted': 1};
    expect(confirmedStateObject(await row(x), base)['is_deleted'], 1);
  });

  test('a folder brought back and a full resync keep what was sent', () async {
    final item = (await vault.createEntry(
      parentRef: sub,
      name: 'in Sub',
      fields: const [],
    )).id;
    final (going: going, stays: _) = await vault.rowsToSend();
    expect(await vault.readyToSend(going), contains(item));
    final sent = await db.sentVersions(item);
    expect(sent, hasLength(1));
    // Sub was deleted elsewhere and comes back for it.
    final folder = await row(sub);
    await set(sub, {'is_deleted': 1});
    await db.reviveFolder(
      sub,
      payload: folder['payload'] as Uint8List,
      version: 2,
      payloadHash: folder['payload_hash'] as String,
      clientSignature: Uint8List(64),
    );
    expect(await db.sentVersions(item), sent);
    expect(
      [for (final r in await db.getDirtyObjects()) r['id']],
      [sub, item],
      reason: 'behind its folder',
    );
    final from = await madeFrom(await db.database, await row(sub));
    await db.replaceSnapshotAndCommitCheckpoint(
      objects: await db.getAllObjects(),
      kept: const [],
      seq: 9,
      checkpointKey: 'sync_checkpoint:test',
      encryptedCheckpoint: 'x',
    );
    expect(await db.sentVersions(item), sent);
    expect(await madeFrom(await db.database, await row(sub)), from);
  });
}
