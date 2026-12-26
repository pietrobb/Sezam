/// web-p7 review 7 B1, B3 (OPERATOR RULE): the copy a queued change was made
/// on.
///
/// A queued row is the change; its base_version and base_hash only name the
/// copy it builds on. Alice may write Fin, not Ops. Carol, with the server,
/// forges the move of Alice's folder S2 into Ops: the server refuses her
/// edit below S2 on every push, and S2 put back by 'Keep my changes' too
/// (leaving Ops needs write access there). 'Use the server's version' had
/// nothing to go back to: the server's copy is one the pulls refused, and the
/// phone held only the change. Every way ended in the same conflict.
///
/// The row as it was when its write was queued is kept here (a setting per
/// row) until the write leaves the outbox. It is the copy this phone held:
/// the server's copy it took, or its own one the server confirmed. Only this
/// phone's own earlier state is put back; no server data is trusted for it.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:sqflite/sqflite.dart';

const queuedBasePrefix = 'queued_base_copy:';

const _blobs = {'payload', 'client_signature'};

/// Before [id]'s row changes in a write that queues it: the row as it is,
/// when no write of it is queued yet.
Future<void> keepQueuedBase(DatabaseExecutor txn, String id) async {
  final queued = await txn.query(
    'outbox',
    columns: ['seq'],
    where: "kind = 'write' AND object_id = ?",
    whereArgs: [id],
  );
  if (queued.isNotEmpty) return;
  final rows = await txn.query(
    'vault_objects',
    where: 'id = ?',
    whereArgs: [id],
  );
  if (rows.isEmpty) return;
  await txn.insert('settings', {
    'key': '$queuedBasePrefix$id',
    'value': jsonEncode({
      for (final MapEntry(:key, :value) in rows.first.entries)
        key: value is Uint8List ? base64Encode(value) : value,
    }),
  }, conflictAlgorithm: ConflictAlgorithm.replace);
}

/// The write of [id] left the outbox.
Future<void> forgetQueuedBase(DatabaseExecutor txn, String id) => txn.delete(
  'settings',
  where: 'key IN (?, ?)',
  whereArgs: ['$queuedBasePrefix$id', '$keyOnlyPrefix$id'],
);

/// R13 b3: the version and payload hash of a queued write that only seals the
/// copy the server holds with the folder's new key
/// (VaultService._resealOwnSent). The user changed nothing: when another
/// device of the account sealed the same copy, a colleague edited it or it was
/// deleted, there is no conflict to ask about, and "keep mine" would put the
/// older text over the newer one. An edit or delete of the row afterwards is
/// the user's own: it is at another version (a delete keeps the payload).
const keyOnlyPrefix = 'key_only_change:';

Future<void> noteKeyOnly(
  DatabaseExecutor txn,
  String id,
  int version,
  String? hash,
) => txn.insert('settings', {
  'key': '$keyOnlyPrefix$id',
  'value': '$version:$hash',
}, conflictAlgorithm: ConflictAlgorithm.replace);

/// Whether the queued write [row] (id, version, payload_hash) is one of those.
Future<bool> isKeyOnly(DatabaseExecutor db, Map<String, Object?> row) async =>
    (await db.query(
      'settings',
      where: 'key = ? AND value = ?',
      whereArgs: [
        '$keyOnlyPrefix${row['id']}',
        '${row['version']}:${row['payload_hash']}',
      ],
    )).isNotEmpty;

/// Every queued write left the outbox (a full resync).
Future<void> forgetQueuedBases(DatabaseExecutor txn) => txn.delete(
  'settings',
  where: 'key LIKE ? OR key LIKE ?',
  whereArgs: ['$queuedBasePrefix%', '$keyOnlyPrefix%'],
);

/// The row [id] was when its queued write was queued, while that write is
/// queued; else null.
Future<Map<String, Object?>?> queuedBaseOf(
  DatabaseExecutor db,
  String id,
) async {
  final queued = await db.query(
    'outbox',
    columns: ['seq'],
    where: "kind = 'write' AND object_id = ?",
    whereArgs: [id],
  );
  if (queued.isEmpty) return null;
  final rows = await db.query(
    'settings',
    columns: ['value'],
    where: 'key = ?',
    whereArgs: ['$queuedBasePrefix$id'],
  );
  if (rows.isEmpty) return null;
  final held = Map<String, Object?>.from(
    jsonDecode(rows.first['value']! as String) as Map,
  );
  for (final key in _blobs) {
    final value = held[key];
    if (value is String) held[key] = base64Decode(value);
  }
  return held;
}
