/// web-p7 review 2 B1 (OPERATOR RULE): a change below a folder whose server
/// copy this phone's pull refused (Carol, with the server, forges the move of
/// Fin/Sub into Ops). The pull keeps Sub where this phone took it (no leak),
/// the edit of x goes out under Fin's key, and the server, judging in its
/// forged tree, refuses it on every push. No pull conflict named it:
/// getSyncConflicts() was empty, neither 'Keep mine' nor 'Use the server's
/// version' acted, and only a full resync (the edit into a file) ended it.
///
/// Now (as the desktop's rekey_trash conflicts_below_refused and the web's
/// Keep my changes):
/// * the pull keeps the (version, hash) of each folder or item copy the team
///   log refused that this phone holds ([refusedCopiesSetting]); never the
///   copy itself, which is not applied;
/// * a push conflict of a queued change below such a folder is noted
///   ([belowRefusedConflictsSetting]) and listed by getSyncConflicts() while
///   the change is queued and the folder still refused;
/// * 'Keep mine' (the user's choice) queues the refused folders above again
///   as this phone took them, one version above the refused copy and on its
///   (version, hash), and the change behind them (VaultService);
/// * 'Use the server's version' drops a new folder or item (never on the
///   server). An edit or delete is refused and names Keep: the server's copy
///   is one the pulls refused, or below one, and this phone does not hold
///   the copy the change was made on (a queued row keeps only its base's
///   version and hash), so nothing it could go back to is here.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:sqflite/sqflite.dart';

/// {id: [version, hash]} of the folder and item copies the pulls refused
/// that this phone holds (the copy it took stays).
const refusedCopiesSetting = 'team_log_refused_copies';

/// {id: {object_type, server_version, server_payload_hash, detected_at}}:
/// queued changes whose push conflicted below a refused folder.
const belowRefusedConflictsSetting = 'push_conflicts_below_refused';

/// 'Use the server's version' of an edit or delete below a refused folder:
/// the server's copy is not one this phone may take, and the copy the change
/// was made on is not held here; only Keep ends it.
class KeepMineRequired implements Exception {
  KeepMineRequired(this.objectId);
  final String objectId;

  @override
  String toString() =>
      "The server's copy of $objectId is not one this phone may take (the "
      'team log refused it, or the folder above it), and the copy your '
      "change was made on is not held here. Choose 'Keep my changes': it "
      'puts the folder back where this phone holds it and sends your change.';
}

Future<Map<String, dynamic>> _read(DatabaseExecutor db, String key) async {
  final rows = await db.query('settings', where: 'key = ?', whereArgs: [key]);
  if (rows.isEmpty) return <String, dynamic>{};
  final value = jsonDecode(rows.first['value']! as String);
  return value is Map ? Map<String, dynamic>.from(value) : {};
}

Future<void> _write(
  DatabaseExecutor db,
  String key,
  Map<String, dynamic> value,
) async {
  if (value.isEmpty) {
    await db.delete('settings', where: 'key = ?', whereArgs: [key]);
    return;
  }
  await db.insert('settings', {
    'key': key,
    'value': jsonEncode(value),
  }, conflictAlgorithm: ConflictAlgorithm.replace);
}

Future<bool> _queued(DatabaseExecutor db, String id) async => (await db.query(
  'outbox',
  where: "kind = 'write' AND object_id = ?",
  whereArgs: [id],
)).isNotEmpty;

Future<Map<String, Object?>?> _row(DatabaseExecutor db, String id) async {
  final rows = await db.query(
    'vault_objects',
    where: 'id = ?',
    whereArgs: [id],
  );
  return rows.isEmpty ? null : rows.first;
}

/// After a pull's commit: [refused] (id -> (version, hash)) are the copies
/// it refused, [taken] the ids it took. A full resync starts afresh.
Future<void> noteRefusedCopies(
  Database db,
  Map<String, List<Object?>> refused,
  Set<String> taken, {
  required bool fullResync,
}) => db.transaction((txn) async {
  final copies = fullResync
      ? <String, dynamic>{}
      : await _read(txn, refusedCopiesSetting);
  copies.removeWhere((id, _) => taken.contains(id));
  copies.addAll(refused);
  await _write(txn, refusedCopiesSetting, copies);
});

/// The (version, hash) of the copy of [id] the pulls refused, if any.
Future<({int version, String hash})?> refusedCopyOf(
  DatabaseExecutor db,
  String id,
) async {
  final copy = (await _read(db, refusedCopiesSetting))[id];
  if (copy is! List || copy.length != 2) return null;
  final version = copy[0];
  final hash = copy[1];
  if (version is! int || hash is! String) return null;
  return (version: version, hash: hash);
}

/// The folders above [id] in this phone's tree (from its own parent up),
/// topmost first, whose server copy the pulls refused and that this phone
/// holds at or below that copy's version (not sent above it yet).
Future<List<({String id, int version, String hash})>> refusedFoldersAbove(
  DatabaseExecutor db,
  String id,
) async {
  final copies = await _read(db, refusedCopiesSetting);
  if (copies.isEmpty) return const [];
  final out = <({String id, int version, String hash})>[];
  final seen = <String>{id};
  var folder = (await _row(db, id))?['parent_ref'] as String?;
  while (folder != null && seen.add(folder)) {
    final row = await _row(db, folder);
    if (row == null) break;
    final copy = await refusedCopyOf(db, folder);
    if (copy != null && (row['version'] as int) <= copy.version) {
      out.add((id: folder, version: copy.version, hash: copy.hash));
    }
    folder = row['parent_ref'] as String?;
  }
  return out.reversed.toList();
}

/// After a push: [conflicts] (the server's unsigned replies) of queued
/// changes below a refused folder are noted. Their server version and hash
/// are shown only; a change kept builds on the refused copy the pull stored.
Future<void> noteConflictsBelowRefused(
  Database db,
  List<Map<String, dynamic>> conflicts,
) => db.transaction((txn) async {
  final noted = await _read(txn, belowRefusedConflictsSetting);
  var changed = false;
  for (final c in conflicts) {
    final id = c['id'];
    if (id is! String || !await _queued(txn, id)) continue;
    final row = (await _row(txn, id))!;
    // A key or an envelope is never one (Keep could not seal it again).
    if (!const {'node', 'entry'}.contains(row['object_type'])) continue;
    if ((await refusedFoldersAbove(txn, id)).isEmpty) continue;
    final version = c['server_version'];
    final hash = c['server_payload_hash'];
    noted[id] = {
      'object_type': row['object_type'],
      'server_version': version is int ? version : 0,
      'server_payload_hash': hash is String ? hash : null,
      'detected_at':
          (noted[id] as Map?)?['detected_at'] ??
          DateTime.now().millisecondsSinceEpoch,
    };
    changed = true;
  }
  if (changed) await _write(txn, belowRefusedConflictsSetting, noted);
});

/// The noted conflict of [id] while it still waits so (queued, below a
/// folder the pulls refused): (the note, the refused folders above, topmost
/// first); else null.
Future<
  ({
    Map<String, dynamic> note,
    List<({String id, int version, String hash})> folders,
  })?
>
belowRefusedConflict(DatabaseExecutor db, String id) async {
  final note = (await _read(db, belowRefusedConflictsSetting))[id];
  if (note is! Map || !await _queued(db, id)) return null;
  final folders = await refusedFoldersAbove(db, id);
  if (folders.isEmpty) return null;
  return (note: Map<String, dynamic>.from(note), folders: folders);
}

/// The noted conflicts that still wait, as sync_conflicts rows (no server
/// copy to take: the server's is one the pulls refused, or below one).
Future<List<Map<String, dynamic>>> belowRefusedConflictRows(
  DatabaseExecutor db,
) async {
  final out = <Map<String, dynamic>>[];
  for (final id in (await _read(db, belowRefusedConflictsSetting)).keys) {
    // A server copy the pull held aside names the conflict itself.
    final shadow = await db.query(
      'sync_conflicts',
      where: 'object_id = ?',
      whereArgs: [id],
    );
    if (shadow.isNotEmpty) continue;
    final held = await belowRefusedConflict(db, id);
    if (held == null) continue;
    out.add({
      'object_id': id,
      'object_type': held.note['object_type'],
      'local_version': (await _row(db, id))!['version'],
      'server_version': held.note['server_version'],
      'server_payload': Uint8List(0),
      'server_payload_hash': held.note['server_payload_hash'],
      'server_commit_seq': null,
      'detected_at': held.note['detected_at'],
      'server_row': null,
      'below_refused_folder': held.folders.last.id,
    });
  }
  return out;
}

Future<void> dropBelowRefusedConflict(DatabaseExecutor db, String id) async {
  final noted = await _read(db, belowRefusedConflictsSetting);
  if (noted.remove(id) != null) {
    await _write(db, belowRefusedConflictsSetting, noted);
  }
}
