// web-p7 review 2 B1: the rules of a change below a folder whose server copy
// the pulls refused (services/below_refused.dart), each guard with its case.
// tests/test_r13_phone_conflict_below_refused_folder.py runs the phone
// against the real server; it runs this file too.

import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/below_refused.dart';
import 'package:sezam_mobile/services/database_service.dart';

import 'support/real_server_phone.dart';

void main() {
  late Directory appDir;
  final db = DatabaseService();

  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_below_refused_');
    await setUpPhone(appDir.path);
  });

  tearDownAll(() async {
    await db.close();
    await appDir.delete(recursive: true);
  });

  String id(String name) => name.padLeft(26, '0');

  Future<void> row(
    String oid,
    String? parent,
    int version, {
    String type = 'node',
    bool queued = false,
  }) => db.upsertObject(
    id: id(oid),
    objectType: type,
    payload: Uint8List(10 + version),
    parentRef: parent == null ? null : id(parent),
    version: version,
    commitSeq: 1,
    payloadHash: 'h$oid$version',
    clientSignature: Uint8List(64),
    queued: queued,
  );

  Future<void> refused(
    Map<String, int> copies, {
    Set<String> taken = const {},
    bool full = false,
  }) async => noteRefusedCopies(
    await db.database,
    {
      for (final e in copies.entries) id(e.key): [e.value, 'r${e.key}'],
    },
    {for (final t in taken) id(t)},
    fullResync: full,
  );

  Future<List<String>> above(String oid) async => [
    for (final f in await refusedFoldersAbove(await db.database, id(oid))) f.id,
  ];

  Future<List<String>> listed() async => [
    for (final r in await belowRefusedConflictRows(await db.database))
      r['object_id'] as String,
  ];

  test(
    'only the copy a full resync kept gives way to any copy (int10-e2)',
    () async {
      Map<String, dynamic> held(int version, {bool queued = false}) => {
        'id': id('K'),
        'version': version,
        'payload_hash': 'h$version',
        'queued': queued ? 1 : 0,
      };
      Future<bool Function(Map<String, dynamic>?)> after(
        Map<String, dynamic> kept,
      ) async {
        final sql = await db.database;
        await sql.transaction((txn) => noteKeptThroughResync(txn, [kept]));
        return keptThroughResync(sql);
      }

      final gives = await after(held(2));
      expect(gives(held(2)), isTrue);
      expect(gives(null), isFalse);
      expect(gives({...held(2), 'id': id('L')}), isFalse);
      // Another content of that version, or a later one: the row is another copy.
      expect(gives({...held(2), 'payload_hash': 'x'}), isFalse);
      expect(gives({...held(2), 'version': 3}), isFalse);
      // An unsent change meets the server's copy as a conflict.
      expect(gives(held(2, queued: true)), isFalse);
      // Kept unsent and sent later: the server's own copy by then.
      expect((await after(held(3, queued: true)))(held(3)), isFalse);
      // The next full resync starts afresh.
      expect((await after(held(4)))(held(2)), isFalse);
    },
  );

  test('the refused folders above, topmost first, while held at or below '
      'the refused copy; a cycle ends', () async {
    await row('A', null, 1);
    await row('B', 'A', 1);
    await row('I', 'B', 2, type: 'entry', queued: true);
    await refused({'A': 2, 'B': 3}, full: true);
    expect(await above('I'), [id('A'), id('B')]);
    final folders = await refusedFoldersAbove(await db.database, id('I'));
    expect([folders.first.version, folders.first.hash], [2, 'rA']);
    await row('B', 'A', 4); // sent above the refused copy since
    expect(await above('I'), [id('A')]);
    await row('C', 'D', 1);
    await row('D', 'C', 1);
    await row('J', 'C', 1, type: 'entry', queued: true);
    await refused({'C': 2, 'D': 2}, full: true);
    expect(await above('J'), [id('D'), id('C')]);
  });

  test('a push conflict is noted for a queued folder or item below a refused '
      'folder only, and listed while it waits so', () async {
    await row('F', null, 1);
    await row('G', null, 1);
    await row('X', 'F', 2, type: 'entry', queued: true);
    await row('K', 'F', 1, type: 'entry'); // nothing queued
    await row('E', 'F', 1, type: 'envelope', queued: true);
    await row('L', 'G', 2, type: 'entry', queued: true); // G is not refused
    await refused({'F': 2}, full: true);
    await noteConflictsBelowRefused(await db.database, [
      {'id': id('X'), 'server_version': 2, 'server_payload_hash': 's'},
      {'id': id('K')},
      {'id': id('E')},
      {'id': id('L')},
      {'id': 5},
    ]);
    expect(await listed(), [id('X')]);
    final rows = await belowRefusedConflictRows(await db.database);
    expect(rows.single['below_refused_folder'], id('F'));
    expect(rows.single['server_version'], 2);
    expect(rows.single['local_version'], 2);
    expect([
      for (final c in await db.getSyncConflicts()) c['object_id'],
    ], contains(id('X')));
    expect([
      for (final c in await db.getSyncConflictShadows()) c['object_id'],
    ], isNot(contains(id('X'))));
    // The folder put back above the refused copy (a Keep, whose push the
    // server refused again: a note left after a Keep is a new one): still a
    // conflict while noted (web-p7 review 3 B5: Use the server's version
    // then offers the full resync), with no folder left to put back.
    await row('F', null, 3);
    expect(await listed(), [id('X')]);
    final again = await belowRefusedConflict(await db.database, id('X'));
    expect(again!.folders, isEmpty);
    expect(again.nearest, id('F'));
    await row('F', null, 1);
    expect(await listed(), [id('X')]);
    // A later pull took a copy of the folder.
    await refused({}, taken: {'F'});
    expect(await listed(), isEmpty);
    await refused({'F': 2});
    expect(await listed(), [id('X')]);
    // Nothing queued any more (sent, or another way out): no conflict.
    await db.applyPullAndCommitCheckpoint(
      objects: [
        {
          ...{...(await db.getObject(id('X')))!}..remove('queued'),
          'commit_seq': 9,
        },
      ],
      seq: 9,
      checkpointKey: 'sync_checkpoint:test',
      encryptedCheckpoint: 'x',
    );
    expect(await listed(), isEmpty);
    await row('X', 'F', 3, type: 'entry', queued: true);
    expect(await listed(), [id('X')]);
    // A server copy the pull held aside names the conflict itself.
    await db.holdServerCopyAside({
      'id': id('X'),
      'object_type': 'entry',
      'version': 3,
      'payload': Uint8List(3),
      'payload_hash': 'srv',
      'commit_seq': 4,
      'parent_ref': id('F'),
      'is_deleted': 0,
    }, localVersion: 2);
    expect(await listed(), isEmpty);
    expect(
      [
        for (final c in await db.getSyncConflicts()) c['object_id'],
      ].where((c) => c == id('X')),
      hasLength(1),
    );
  });

  test('a full resync starts afresh; a copy taken later goes', () async {
    await refused({'P': 2}, full: true);
    expect(await refusedCopyOf(await db.database, id('P')), (
      version: 2,
      hash: 'rP',
    ));
    await refused({'Q': 3}, taken: {'P'});
    expect(await refusedCopyOf(await db.database, id('P')), isNull);
    expect(await refusedCopyOf(await db.database, id('Q')), isNotNull);
    await refused({}, full: true);
    expect(await refusedCopyOf(await db.database, id('Q')), isNull);
  });

  test('a change goes out behind the folders put back, with what was sent '
      'of it', () async {
    await row('S', null, 1);
    await row('M', 'S', 2, type: 'entry', queued: true);
    await row('S', null, 3, queued: true);
    final m = (await db.getObject(id('M')))!;
    expect(await db.readyToSend(m, m), isTrue);
    expect(
      [
        for (final r in await db.getDirtyObjects())
          if (r['id'] == id('M') || r['id'] == id('S')) r['id'],
      ],
      [id('M'), id('S')],
    );
    await db.requeueBehind(id('M'));
    expect(
      [
        for (final r in await db.getDirtyObjects())
          if (r['id'] == id('M') || r['id'] == id('S')) r['id'],
      ],
      [id('S'), id('M')],
    );
    expect(await db.highestSentVersion(id('M')), 2);
  });

  test("'Use the server's version' of a new item drops it here", () async {
    await row('T', null, 1);
    await db.upsertObject(
      id: id('N'),
      objectType: 'entry',
      payload: Uint8List(4),
      parentRef: id('T'),
      version: 1,
      payloadHash: 'n',
      clientSignature: Uint8List(64),
      queued: true,
    );
    await refused({'T': 2}, full: true);
    await noteConflictsBelowRefused(await db.database, [
      {'id': id('N'), 'server_version': 0},
    ]);
    expect(await listed(), [id('N')]);
    await db.dropNewBelowRefused(id('N'));
    expect(await db.getObject(id('N')), isNull);
    expect(await listed(), isEmpty);
    expect(await belowRefusedConflict(await db.database, id('N')), isNull);
  });
}
