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
///   server). Review 7 B1, B3: an edit or delete is dropped too, exported
///   first, with the folders Keep put back for it: each goes back to the
///   copy this phone held when it was queued (queued_base.dart). Before, it
///   raised KeepMineRequired (nothing to go back to was held), and a member
///   whose Keep the server refuses for good had no way out.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:sqflite/sqflite.dart';

import 'sync_service.dart' show notServedSetting, retiredKeyHeldSetting;

/// {id: [version, hash]} of the folder and item copies the pulls refused
/// that this phone holds (the copy it took stays).
const refusedCopiesSetting = 'team_log_refused_copies';

/// web-p7 review 3 B2: {id: state fields} of a row as the state hash
/// counted it before 'Keep my changes' built it on a copy the pulls refused
/// (the folder put back, the change on its own refused copy). That copy is
/// not the one this phone's checkpoint counts: counted as the row's new
/// base, a pull at the same seq after a push the server refused again said
/// STATE MISMATCH.
const stateBeforeKeepSetting = 'state_before_refused_rebase';

/// {id: {object_type, server_version, server_payload_hash, detected_at}}:
/// queued changes whose push conflicted below a refused folder.
const belowRefusedConflictsSetting = 'push_conflicts_below_refused';

/// R13 int10-e2: {id: [version, hash]} of the copies the last full resync
/// kept over the server's (the log refuses the server's, or it waits). The
/// server went back; the state it has now is the one the user took. K3's copy
/// of an item, made after that resync, has the version of the copy kept here:
/// judged against it, it was an equivocation for good, the folder looked empty
/// and the honest server was called untrustworthy. The mark is of that copy
/// alone (as the page's `before_restore`): once the row is another one, sent
/// or taken, a second content of its version is reported again.
const keptThroughResyncSetting = 'kept_through_full_resync';

/// In a full resync's transaction: [rows] stayed as this phone held them.
Future<void> noteKeptThroughResync(
  DatabaseExecutor txn,
  List<Map<String, dynamic>> rows,
) => _write(txn, keptThroughResyncSetting, {
  for (final row in rows)
    if (row['queued'] != 1)
      row['id'] as String: [row['version'], row['payload_hash']],
});

/// Whether [held], a row of this phone, is still the copy its last full resync
/// kept, so that any copy the log accepts replaces it.
Future<bool Function(Map<String, dynamic>? held)> keptThroughResync(
  DatabaseExecutor db,
) async {
  final kept = await _read(db, keptThroughResyncSetting);
  return (held) {
    final copy = held == null || held['queued'] == 1 ? null : kept[held['id']];
    return copy is List &&
        copy.length == 2 &&
        copy[0] == held!['version'] &&
        copy[1] == held['payload_hash'];
  };
}

/// R13 b3: whether the server's copy of a clean row of this phone is, as far
/// as known, the very copy held: not one the last full resync kept over the
/// server's, nor one the server has a newer copy of that the pulls refused or
/// that waits for its signer, nor one its full list left out. A copy refused
/// here that is the row itself (after a full resync: the key it is under was
/// replaced) is the server's.
Future<bool Function(Map<String, dynamic> row)> serverHoldsIt(
  DatabaseExecutor db,
) async {
  final refused = await _read(db, refusedCopiesSetting);
  final waiting = await _read(db, retiredKeyHeldSetting);
  final kept = await keptThroughResync(db);
  final rows = await db.query(
    'settings',
    where: 'key = ?',
    whereArgs: [notServedSetting],
  );
  final notServed = rows.isEmpty
      ? const []
      : jsonDecode(rows.first['value']! as String) as List;
  return (row) {
    final copy = refused[row['id']];
    if (copy is List &&
        copy[0] == row['version'] &&
        copy[1] == row['payload_hash']) {
      return true;
    }
    return !kept(row) &&
        !(copy is List && (copy[0] as int) >= (row['version'] as int)) &&
        !waiting.containsKey(row['id']) &&
        !notServed.contains(row['id']);
  };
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
  // A full resync counts each row as it holds it.
  if (fullResync) await _write(txn, stateBeforeKeepSetting, {});
});

/// Before the row [id] is built on [over], a copy the pulls refused: what
/// the state hash counts for it now ([fields]), kept once.
Future<void> noteStateBeforeKeep(
  DatabaseExecutor db,
  String id,
  ({int version, String hash}) over,
  Map<String, Object?> fields,
) async {
  final before = await _read(db, stateBeforeKeepSetting);
  final kept = before[id];
  // Built on that copy already (Keep again): what was counted before stays.
  if (kept is Map &&
      kept['built_on'] is List &&
      (kept['built_on'] as List).length == 2 &&
      (kept['built_on'] as List)[0] == over.version &&
      (kept['built_on'] as List)[1] == over.hash) {
    return;
  }
  before[id] = {
    'fields': fields,
    'built_on': [over.version, over.hash],
  };
  await _write(db, stateBeforeKeepSetting, before);
}

/// web-p7 review 7 B1: [id]'s change was dropped; its row counts itself.
Future<void> forgetStateBeforeKeep(DatabaseExecutor db, String id) async {
  final before = await _read(db, stateBeforeKeepSetting);
  if (before.remove(id) != null) {
    await _write(db, stateBeforeKeepSetting, before);
  }
}

/// The state hash fields kept by [noteStateBeforeKeep] of each queued row
/// still built on that refused copy (its base is that copy); a row sent,
/// taken or built on another copy since counts itself.
Future<Map<String, Map<String, dynamic>>> statesBeforeKeep(
  DatabaseExecutor db,
) async {
  final out = <String, Map<String, dynamic>>{};
  final before = await _read(db, stateBeforeKeepSetting);
  for (final MapEntry(key: id, :value) in before.entries) {
    if (value is! Map || value['fields'] is! Map) continue;
    final on = value['built_on'];
    final row = await _row(db, id);
    if (on is! List || on.length != 2 || row == null) continue;
    if (!await _queued(db, id) || row['commit_seq'] == null) continue;
    if (row['base_version'] != on[0] || row['base_hash'] != on[1]) continue;
    out[id] = {...Map<String, dynamic>.from(value['fields'] as Map), 'id': id};
  }
  return out;
}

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
/// topmost first, whose server copy the pulls refused, each with whether
/// this phone holds it at or below that copy's version (not put back yet).
Future<List<({String id, int version, String hash, bool pending})>>
_refusedAbove(DatabaseExecutor db, String id) async {
  final copies = await _read(db, refusedCopiesSetting);
  if (copies.isEmpty) return const [];
  final out = <({String id, int version, String hash, bool pending})>[];
  final seen = <String>{id};
  var folder = (await _row(db, id))?['parent_ref'] as String?;
  while (folder != null && seen.add(folder)) {
    final row = await _row(db, folder);
    if (row == null) break;
    final copy = await refusedCopyOf(db, folder);
    if (copy != null) {
      out.add((
        id: folder,
        version: copy.version,
        hash: copy.hash,
        pending: (row['version'] as int) <= copy.version,
      ));
    }
    folder = row['parent_ref'] as String?;
  }
  return out.reversed.toList();
}

/// The folders above [id] in this phone's tree (from its own parent up),
/// topmost first, whose server copy the pulls refused and that this phone
/// holds at or below that copy's version (not sent above it yet).
Future<List<({String id, int version, String hash})>> refusedFoldersAbove(
  DatabaseExecutor db,
  String id,
) async => [
  for (final f in await _refusedAbove(db, id))
    if (f.pending) (id: f.id, version: f.version, hash: f.hash),
];

/// web-p7 review 7 B1: the folders above [id] (topmost first) whose server
/// copy the pulls refused and that 'Keep my changes' put back (sealed above
/// that copy), still queued.
Future<List<String>> foldersPutBackAbove(
  DatabaseExecutor db,
  String id,
) async => [
  for (final f in await _refusedAbove(db, id))
    if (!f.pending && await _queued(db, f.id)) f.id,
];

/// After a push: [conflicts] (the server's unsigned replies) of queued
/// changes below a refused folder, or over a copy of their own the pulls
/// refused (review 3 B3), are noted. Their server version and hash are
/// shown only; a change kept builds on the refused copy the pull stored.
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
    if ((await _refusedAbove(txn, id)).isEmpty &&
        await refusedCopyOf(txn, id) == null) {
      continue;
    }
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
/// folder the pulls refused, or over a copy of its own they refused, while
/// that record stands: a note is made by a push the server refused, and
/// Keep drops it, so one left after a Keep is a push the server refused
/// again): (the note, the folders above not put back yet, topmost first,
/// the nearest refused folder above, whether its own copy was refused);
/// else null.
Future<
  ({
    Map<String, dynamic> note,
    List<({String id, int version, String hash})> folders,
    String? nearest,
    bool ownRefused,
  })?
>
belowRefusedConflict(DatabaseExecutor db, String id) async {
  final note = (await _read(db, belowRefusedConflictsSetting))[id];
  if (note is! Map || !await _queued(db, id)) return null;
  final above = await _refusedAbove(db, id);
  final ownRefused = await refusedCopyOf(db, id) != null;
  if (above.isEmpty && !ownRefused) return null;
  return (
    note: Map<String, dynamic>.from(note),
    folders: [
      for (final f in above)
        if (f.pending) (id: f.id, version: f.version, hash: f.hash),
    ],
    nearest: above.isEmpty ? null : above.last.id,
    ownRefused: ownRefused,
  );
}

/// web-p7 review 3 B1: what 'Keep my changes' of the noted conflict of
/// [id] does while a refused record above it, or of its own, stands (the
/// dialog keeps each conflict it listed, one by one: a folder the first
/// one put back is not pending for the second, which still goes this way,
/// never over a server copy it holds no hash of): the folders to put back,
/// topmost first (none already put back), and its own refused copy, if
/// any; else null.
Future<
  ({
    List<({String id, int version, String hash})> folders,
    ({int version, String hash})? own,
  })?
>
keepBelowRefusedPlan(DatabaseExecutor db, String id) async {
  // (Only a queued change is kept: keepLocalChange, belowRefusedConflict.)
  final note = (await _read(db, belowRefusedConflictsSetting))[id];
  if (note is! Map) return null;
  final above = await _refusedAbove(db, id);
  final own = await refusedCopyOf(db, id);
  if (above.isEmpty && own == null) return null;
  return (
    folders: [
      for (final f in above)
        if (f.pending) (id: f.id, version: f.version, hash: f.hash),
    ],
    own: own,
  );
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
      'below_refused_folder': held.nearest,
      'server_copy_refused': held.ownRefused,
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
