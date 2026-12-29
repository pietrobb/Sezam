/// Sezam DatabaseService — SQLite local vault storage.
///
/// Schema mirrors the server's vault_objects table for seamless sync.
/// All payloads are stored encrypted (E2E envelope blobs).

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/services.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:sqflite/sqflite.dart';

import 'below_refused.dart';
import 'key_store.dart';
import 'queued_base.dart';
import 'sync_core.dart';

/// The vault database is of another schema version than this app's
/// (R11 part 3: one schema; nothing upgrades an older one).
class VaultSchemaRefused implements Exception {
  final String message;
  const VaultSchemaRefused(this.message);
  @override
  String toString() => message;
}

/// A `.sezam-key` or unsent-changes export this app writes.
bool isExportFileName(String name) =>
    (name.startsWith('sezam-') && name.endsWith('.sezam-key')) ||
    (name.endsWith('.json') &&
        (name.startsWith('sezam_unsent_') || name.startsWith('sezam_dirty_')));

/// The accepted row is now the server's: its own base.
Map<String, Object?> buildMarkCleanUpdate(
  int? commitSeq, {
  required int version,
  required String? payloadHash,
}) => {
  if (commitSeq != null) 'commit_seq': commitSeq,
  'base_version': version,
  'base_hash': payloadHash,
};

/// docs/SYNC_SINGLE_SOURCE.md point 3: an object has an unsent change exactly
/// when the outbox holds a write for it; the row carries no flag. Rows read
/// through [DatabaseService] carry it as the computed column `queued` (0/1).
const queuedSql =
    "EXISTS (SELECT 1 FROM outbox o WHERE o.kind = 'write' "
    'AND o.object_id = vault_objects.id)';
const _rowColumns = ['*', '$queuedSql AS queued'];

/// The account's rejoin to a server restored from an older backup
/// (AuthService.rejoinServer); its body is the stage ('rejoin', 'resync').
const outboxRejoin = 'rejoin';

/// A row as the verified server copy: its own base, nothing queued.
Map<String, Object?> asServerCopy(Map<String, Object?> row) => {
  for (final entry in row.entries)
    if (entry.key != 'queued') entry.key: entry.value,
  'base_version': row['version'],
  'base_hash': row['payload_hash'],
};

Future<void> _queueWrite(DatabaseExecutor db, String id) => db.rawInsert(
  "INSERT OR IGNORE INTO outbox (kind, object_id) VALUES ('write', ?)",
  [id],
);

Future<void> _dropWrite(DatabaseExecutor db, String id) async {
  await _unqueue(db, id);
  await forgetQueuedBase(db, id); // web-p7 review 7 B1
}

Future<void> _unqueue(DatabaseExecutor db, String id) => db.delete(
  'outbox',
  where: "kind = 'write' AND object_id = ?",
  whereArgs: [id],
);

Future<List<Map<String, Object?>>> _write(DatabaseExecutor db, String id) =>
    db.query(
      'outbox',
      columns: ['body'],
      where: "kind = 'write' AND object_id = ?",
      whereArgs: [id],
    );

Future<bool> _queued(DatabaseExecutor db, String id) async =>
    (await _write(db, id)).isNotEmpty;

/// The write of [id] goes behind the others (a new one is queued there); what
/// was sent of it and the copy it was made on stay kept.
Future<void> _queueBehind(DatabaseExecutor db, String id) async {
  final body = (await _write(db, id)).firstOrNull?['body'];
  await _unqueue(db, id);
  await db.insert('outbox', {'kind': 'write', 'object_id': id, 'body': body});
}

Future<List<({int version, String hash})>> _sentVersions(
  DatabaseExecutor db,
  String id,
) async =>
    decodeSentVersions((await _write(db, id)).firstOrNull?['body'] as String?);

/// The queued change of [row]'s id builds on [row] (the verified server copy)
/// from now on: its base, the copy it was made on, and no open question, in
/// the caller's transaction. Nothing typed changes.
Future<void> _buildOn(DatabaseExecutor txn, Map<String, Object?> row) async {
  await txn.update(
    'vault_objects',
    {
      'base_version': row['version'],
      'base_hash': row['payload_hash'],
      'commit_seq': row['commit_seq'],
    },
    where: 'id = ?',
    whereArgs: [row['id']],
  );
  await holdQueuedBase(txn, asServerCopy(row));
  await _dropQuestion(txn, row['id']! as String);
}

Future<void> _dropQuestion(DatabaseExecutor txn, String id) =>
    txn.delete('sync_conflicts', where: 'object_id = ?', whereArgs: [id]);

/// What the server copy [object] does to the unsent change [local], made on
/// [from] ([madeFrom]; null: not known): the shared core decides
/// (core/src/pull.rs), as on the desktop and the page.
String pulledDecision(
  Map<String, Object?> local,
  Map<String, Object?>? from,
  Map<String, Object?> object, {
  bool ownEarlierPush = false,
  bool saysMine = false,
  bool saysBase = false,
}) =>
    syncCore('decide_pulled', {
          'unsent': {
            'version': local['version'],
            'hash': local['payload_hash'] ?? '',
            'parent_ref': local['parent_ref'],
            'is_deleted': local['is_deleted'] == 1,
            'base': local['base_version'] == null
                ? null
                : {
                    'version': local['base_version'],
                    'hash': local['base_hash'] ?? '',
                    if (from != null) ...{
                      'parent_ref': from['parent_ref'],
                      'is_deleted': from['is_deleted'] == 1,
                    },
                  },
          },
          'pulled': {
            'version': object['version'],
            'hash': object['payload_hash'] ?? '',
            'parent_ref': object['parent_ref'],
            'is_deleted': object['is_deleted'] == 1,
            'own_earlier_push': ownEarlierPush,
            'says_mine': saysMine,
            'says_base': saysBase,
          },
        })
        as String;

/// What [DatabaseService.readyToSend] kept on a write's outbox row.
List<({int version, String hash})> decodeSentVersions(String? body) {
  if (body == null) return const [];
  try {
    return [
      for (final item in jsonDecode(body) as List)
        if (item is List &&
            item.length == 2 &&
            item[0] is int &&
            item[1] is String)
          (version: item[0] as int, hash: item[1] as String),
    ];
  } on FormatException {
    return const [];
  }
}

/// R17-N1: a copy is the whole message its signer signed, not its payload
/// alone: the version held served with another parent or as deleted is an
/// equivocation, never the copy held. As the web (heldCopyKey).
String heldCopyKey(
  String objectType,
  String? parentRef,
  String? targetUserId,
  bool isDeleted,
  String? payloadHash,
) {
  if (payloadHash == null || payloadHash.isEmpty) return '';
  return [
    objectType,
    parentRef ?? '',
    targetUserId ?? '',
    isDeleted ? 1 : 0,
    payloadHash.toLowerCase(),
  ].join('|');
}

/// Review c78fd19 (as the web): a delta pull never takes a folder or entry
/// back to an older version than the copy the phone holds of the server, nor
/// to another copy of that version (equivocation); the held copy stays, as on
/// the desktop: the shared core decides (core/src/pull.rs against_held). A
/// queued change meets every copy in decide_pulled instead, and a tombstone
/// the server collected below its GC floor may come back (stateful test SM8).
bool pulledIsStale(
  Map<String, dynamic>? held, {
  required String objectType,
  required int version,
  required String? hash,
  required int gcFloor,
  String? parentRef,
  String? targetUserId,
  bool isDeleted = false,
}) {
  final decision = heldDecision(
    held,
    objectType: objectType,
    version: version,
    hash: hash,
    gcFloor: gcFloor,
    parentRef: parentRef,
    targetUserId: targetUserId,
    isDeleted: isDeleted,
  );
  return decision == 'keep_held' || decision == 'equivocation';
}

/// Review c02cc47 R17-R9s: told to the user as on the desktop
/// and the web: the words are the core's (core/src/pull.rs).
String equivocationWarning(List<String> ids) =>
    syncCore('equivocation_warning', {'ids': ids}) as String;

/// The shared core's decision on a pulled copy against the one held:
/// 'apply', 'keep_held' or 'equivocation' (another copy of the version held).
String heldDecision(
  Map<String, dynamic>? held, {
  required String objectType,
  required int version,
  required String? hash,
  required int gcFloor,
  String? parentRef,
  String? targetUserId,
  bool isDeleted = false,
}) {
  if (held == null || held['queued'] == 1) return 'apply';
  if (objectType != 'node' && objectType != 'entry') return 'apply';
  final seq = held['commit_seq'];
  final decision =
      (syncCore('against_held', {
                'items': [
                  {
                    'held': {
                      'version': held['version'] as int,
                      'hash': heldCopyKey(
                        held['object_type'] as String? ?? objectType,
                        held['parent_ref'] as String?,
                        held['target_user_id'] as String?,
                        held['is_deleted'] == 1,
                        held['payload_hash'] as String?,
                      ),
                      'is_deleted': held['is_deleted'] == 1,
                      'queued': false,
                      'commit_seq': seq is int ? seq : null,
                    },
                    'pulled': {
                      'version': version,
                      'hash': heldCopyKey(
                        objectType,
                        parentRef,
                        targetUserId,
                        isDeleted,
                        hash,
                      ),
                    },
                  },
                ],
                'gc_floor_seq': gcFloor,
              })
              as List)
          .first;
  return decision as String;
}

/// The verified server row behind a conflict shadow (payload is stored in
/// its own column; the signature bytes as base64).
String encodeConflictServerRow(Map<String, Object?> row) => jsonEncode({
  for (final entry in row.entries)
    if (entry.key != 'payload')
      entry.key: entry.value is Uint8List
          ? base64Encode(entry.value! as Uint8List)
          : entry.value,
});

/// vault_objects row (clean) rebuilt from [encodeConflictServerRow].
Map<String, Object?> decodeConflictServerRow(String json, Uint8List payload) {
  final row = Map<String, Object?>.from(jsonDecode(json) as Map);
  final signature = row['client_signature'];
  return asServerCopy({
    ...row,
    'payload': payload,
    'client_signature': signature is String ? base64Decode(signature) : null,
  });
}

/// The verified server row an open question ([question], of sync_conflicts)
/// holds aside; null for one asked before v6, which kept only its payload.
Map<String, Object?>? questionCopy(Map<String, Object?>? question) {
  final row = question?['server_row'];
  return row is String
      ? decodeConflictServerRow(
          row,
          Uint8List.fromList(question!['server_payload']! as List<int>),
        )
      : null;
}

class DatabaseService {
  static final DatabaseService _instance = DatabaseService._();
  factory DatabaseService() => _instance;
  DatabaseService._();

  Database? _db;

  Future<void> _createSyncConflictsTable(DatabaseExecutor db) async {
    await db.execute('''
      CREATE TABLE IF NOT EXISTS sync_conflicts (
        object_id TEXT PRIMARY KEY,
        object_type TEXT NOT NULL,
        local_version INTEGER NOT NULL,
        server_version INTEGER NOT NULL,
        server_payload BLOB NOT NULL,
        server_payload_hash TEXT,
        server_commit_seq INTEGER,
        detected_at INTEGER NOT NULL,
        server_row TEXT
      )
    ''');
  }

  /// What waits for the server, in send order (vault/outbox.py on desktop):
  /// a write per object, and operations ([object_id] '') with their state
  /// in [body] (a rejoin's stage).
  Future<void> _createOutboxTable(DatabaseExecutor db) async {
    await db.execute('''
      CREATE TABLE IF NOT EXISTS outbox (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        object_id TEXT,
        body TEXT,
        UNIQUE (kind, object_id)
      )
    ''');
  }

  Future<void> _createKnownKeysTable(DatabaseExecutor db) async {
    await db.execute('''
      CREATE TABLE IF NOT EXISTS known_keys (
        user_id TEXT PRIMARY KEY,
        signing_pk BLOB NOT NULL,
        encryption_pk BLOB NOT NULL,
        fingerprint TEXT NOT NULL,
        first_seen INTEGER NOT NULL,
        last_verified INTEGER NOT NULL
      )
    ''');
  }

  /// Check if the vault database file exists on disk.
  static Future<bool> vaultExists() async {
    return File(await vaultDbPath()).existsSync();
  }

  static const _storageChannel = MethodChannel('sk.sezam/storage');
  static const _dbName = 'sezam_vault.db';

  /// Vault DB location: Application Support/vault (never the user-visible,
  /// iCloud/iTunes-backed-up Documents directory). On iOS the directory is
  /// excluded from backups so the DB and its journal stay device-bound.
  static Future<String> vaultDbPath() async {
    final support = await getApplicationSupportDirectory();
    final dir = Directory(p.join(support.path, 'vault'));
    if (!dir.existsSync()) dir.createSync(recursive: true);
    if (Platform.isIOS) {
      try {
        await _storageChannel.invokeMethod('excludeFromBackup', dir.path);
      } catch (_) {
        // Non-fatal: the DB content is encrypted; the next start retries.
      }
    }
    return p.join(dir.path, _dbName);
  }

  /// Exports (`.sezam-key` with the wrapped keypair and salt, unsent
  /// changes) never go to Documents, which iOS backs up to iCloud/iTunes
  /// (review d615826): Application Support/exports, excluded from backups on
  /// iOS. Unlike the vault DB this fails closed: no export is written where
  /// a backup would copy it.
  static Future<Directory> exportDirectory() async {
    final support = await getApplicationSupportDirectory();
    final dir = Directory(p.join(support.path, 'exports'));
    if (!dir.existsSync()) dir.createSync(recursive: true);
    if (Platform.isIOS) {
      await _storageChannel.invokeMethod('excludeFromBackup', dir.path);
    }
    return dir;
  }

  /// Open (or create) the local vault database.
  Future<Database> get database async {
    if (_db != null) return _db!;
    _db = await _open();
    return _db!;
  }

  Future<Database> _open() async {
    final path = await vaultDbPath();

    return openDatabase(
      path,
      version: 11,
      // R11 part 3: one schema. A database of another version is left as it
      // is (the open's transaction rolls back) and the vault is made again.
      // R1 (plan 3.7, review C11): version 10 only gains the append-only key
      // store (key_store.dart), in the open's transaction; nothing else
      // changes, so the vault keeps its rows.
      onUpgrade: (db, oldVersion, newVersion) async {
        if (oldVersion != 10 || newVersion != 11) {
          throw VaultSchemaRefused(
            'This vault was made by an older Sezam (database version '
            '$oldVersion; this app opens only $newVersion). Create the vault '
            'again; nothing was changed.',
          );
        }
        await createKeyStore(db);
      },
      onDowngrade: (db, oldVersion, newVersion) => throw VaultSchemaRefused(
        'This vault has database version $oldVersion, this app knows up to '
        '$newVersion. Update Sezam to open it; nothing was changed.',
      ),
      onCreate: (db, version) async {
        // vault_objects — encrypted sync objects
        await db.execute('''
          CREATE TABLE vault_objects (
            id TEXT PRIMARY KEY,
            object_type TEXT NOT NULL,
            payload BLOB NOT NULL,
            owner_id TEXT,
            parent_ref TEXT,
            target_user_id TEXT,
            version INTEGER NOT NULL DEFAULT 1,
            commit_seq INTEGER,
            is_deleted INTEGER NOT NULL DEFAULT 0,
            payload_hash TEXT,
            client_signature BLOB,
            modified_at INTEGER,
            write_policy TEXT,
            access_level TEXT,
            signer_id TEXT,
            base_version INTEGER,
            base_hash TEXT
          )
        ''');

        await db.execute(
          'CREATE INDEX idx_vo_type ON vault_objects(object_type)',
        );
        await db.execute(
          'CREATE INDEX idx_vo_parent ON vault_objects(parent_ref)',
        );
        await db.execute(
          'CREATE INDEX idx_vo_seq ON vault_objects(commit_seq)',
        );

        // sync_state — track last pull commit_seq
        await db.execute('''
          CREATE TABLE sync_state (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
          )
        ''');
        await _createSyncConflictsTable(db);
        await _createOutboxTable(db);
        await _createKnownKeysTable(db);
        await createKeyStore(db);

        // settings — app settings
        await db.execute('''
          CREATE TABLE settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
          )
        ''');
      },
    );
  }

  /// Close the database.
  Future<void> close() async {
    await _db?.close();
    _db = null;
  }

  /// Keeps the key a text typed here is sealed under, in the transaction that
  /// stores the text (VaultService); every write that queues one calls it.
  Future<void> Function(
    DatabaseExecutor txn,
    String objectType,
    Uint8List payload,
  )?
  keepKeyOfText;

  // ── CRUD for vault_objects ──

  /// Insert or replace a vault object. [queued]: a local change, its write
  /// goes into the outbox; otherwise the row is the server copy.
  Future<void> upsertObject({
    required String id,
    required String objectType,
    required Uint8List payload,
    String? ownerId,
    String? parentRef,
    String? targetUserId,
    required int version,
    int? commitSeq,
    int isDeleted = 0,
    String? payloadHash,
    Uint8List? clientSignature,
    int? modifiedAt,
    bool queued = false,
    String? writePolicy,
    String? accessLevel,
    ({int version, String? hash})? rebaseOn,
    ({int version, String? hash})? replaces,
    bool keyOnly = false,
  }) async {
    final db = await database;
    await db.transaction((txn) async {
      // Review 18c300f R16-M1: a local edit replaces the version it was made
      // on. A sync that stored another version meanwhile (the edit awaited in
      // between) is not overwritten by an edit numbered like it.
      // The number alone does not say so: a row can come to the same number
      // twice.
      if (replaces != null) {
        final held = await txn.query(
          'vault_objects',
          columns: ['version', 'payload_hash'],
          where: 'id = ?',
          whereArgs: [id],
        );
        final current = held.isEmpty ? null : held.first['version'] as int?;
        if (current != replaces.version ||
            held.first['payload_hash'] != replaces.hash) {
          throw StaleRowException(id, replaces.version, current);
        }
      }
      // web-p7 review 7 B1: the copy a change is made on is kept until it
      // is sent (queued_base.dart).
      if (queued) await keepQueuedBase(txn, id);
      if (keyOnly) await noteKeyOnly(txn, id, version, payloadHash);
      // A server copy is its own base. A local change keeps the base of the
      // row it replaces, unless it is rebased on a newer server copy
      // (conflict "keep mine").
      final ({int? version, String? hash}) base;
      if (!queued) {
        base = (version: version, hash: payloadHash);
      } else if (rebaseOn != null) {
        base = (version: rebaseOn.version, hash: rebaseOn.hash);
      } else {
        final rows = await txn.query(
          'vault_objects',
          columns: ['base_version', 'base_hash'],
          where: 'id = ?',
          whereArgs: [id],
        );
        base = rows.isEmpty
            ? (version: null, hash: null)
            : (
                version: rows.first['base_version'] as int?,
                hash: rows.first['base_hash'] as String?,
              );
      }
      await txn.insert('vault_objects', {
        'id': id,
        'object_type': objectType,
        'payload': payload,
        'owner_id': ownerId,
        'parent_ref': parentRef,
        'target_user_id': targetUserId,
        'version': version,
        'commit_seq': commitSeq,
        'is_deleted': isDeleted,
        'payload_hash': payloadHash,
        'client_signature': clientSignature,
        'modified_at': modifiedAt ?? DateTime.now().millisecondsSinceEpoch,
        'write_policy': writePolicy,
        'access_level': accessLevel,
        'base_version': base.version,
        'base_hash': base.hash,
      }, conflictAlgorithm: ConflictAlgorithm.replace);
      await (queued ? _queueWrite(txn, id) : _dropWrite(txn, id));
      if (queued) await keepKeyOfText?.call(txn, objectType, payload);
    });
  }

  /// Get all objects of a given type.
  Future<List<Map<String, dynamic>>> getObjectsByType(String objectType) async {
    final db = await database;
    return db.query(
      'vault_objects',
      columns: _rowColumns,
      where: 'object_type = ? AND is_deleted = 0',
      whereArgs: [objectType],
    );
  }

  /// Get a single object by ID.
  Future<Map<String, dynamic>?> getObject(String id) async {
    final db = await database;
    final results = await db.query(
      'vault_objects',
      columns: _rowColumns,
      where: 'id = ?',
      whereArgs: [id],
    );
    return results.isEmpty ? null : results.first;
  }

  /// The objects with a queued write, in outbox order (to push).
  Future<List<Map<String, dynamic>>> getDirtyObjects() async {
    final db = await database;
    return db.rawQuery(
      'SELECT v.*, 1 AS queued FROM vault_objects v JOIN outbox o '
      "ON o.kind = 'write' AND o.object_id = v.id ORDER BY o.seq",
    );
  }

  /// The server took [object]. That moves nothing typed here: only a pull
  /// does. "Taken, not pulled yet", "the answer was lost" and "the request was
  /// lost" are one state, and in all three the row is sent again. It ends a
  /// key, and a row that stands at its base: nothing is typed in it, and the
  /// server may never serve it again.
  Future<void> endAccepted(Map<String, dynamic> object, int? commitSeq) async {
    final db = await database;
    await db.transaction((txn) async {
      final ended = await txn.update(
        'vault_objects',
        buildMarkCleanUpdate(
          commitSeq,
          version: object['version'] as int,
          payloadHash: object['payload_hash'] as String?,
        ),
        where:
            'id = ? AND version = ? AND is_deleted = ? AND payload_hash IS ? '
            "AND (object_type NOT IN ('node', 'entry') "
            'OR (base_version = version AND base_hash = payload_hash))',
        whereArgs: [
          object['id'],
          object['version'],
          object['is_deleted'],
          object['payload_hash'],
        ],
      );
      if (ended > 0) await _dropWrite(txn, object['id'] as String);
    });
  }

  /// [id] deleted here, to be sent. [payload] and [parentRef]: the copy it was
  /// made on, so nothing typed and not sent leaves with a delete.
  Future<void> softDelete(
    String id, {
    required Uint8List payload,
    required String? parentRef,
    required int version,
    required String payloadHash,
    required Uint8List clientSignature,
  }) async {
    final db = await database;
    // The base stays the server copy the deleted row was (or was built on).
    await db.transaction((txn) async {
      await keepQueuedBase(txn, id); // web-p7 review 7 B1
      final deleted = await txn.update(
        'vault_objects',
        {
          'is_deleted': 1,
          'payload': payload,
          'parent_ref': parentRef,
          'version': version,
          'payload_hash': payloadHash,
          'client_signature': clientSignature,
          'signer_id': null, // signed here
          'modified_at': DateTime.now().millisecondsSinceEpoch,
        },
        where: 'id = ? AND is_deleted = 0',
        whereArgs: [id],
      );
      if (deleted > 0) await _queueWrite(txn, id);
    });
  }

  /// Deleted folders holding a live item with a queued write (one level).
  Future<List<Map<String, dynamic>>> deletedFoldersWithUnsentWork() async {
    final db = await database;
    return db.rawQuery(
      'SELECT * FROM vault_objects n WHERE n.object_type = ? AND n.is_deleted = 1 '
      'AND EXISTS (SELECT 1 FROM vault_objects c JOIN outbox o '
      "ON o.kind = 'write' AND o.object_id = c.id "
      'WHERE c.parent_ref = n.id AND c.is_deleted = 0)',
      ['node'],
    );
  }

  /// Review f474fc4 R18-H3 (goal #514): drops the queued writes below
  /// [folders] (deleted elsewhere, sealed with a key this phone cannot open)
  /// and below the folders in them, and marks those items deleted here, as
  /// the desktop's discard_work_in_unopened_folders. Returns how many queued
  /// writes were dropped.
  Future<int> discardWorkInFolders(Iterable<String> folders) async {
    final db = await database;
    var dropped = 0;
    await db.transaction((txn) async {
      final inside = {...folders};
      var frontier = [...inside];
      while (frontier.isNotEmpty) {
        final next = <String>[];
        for (final folder in frontier) {
          final rows = await txn.query(
            'vault_objects',
            columns: ['id'],
            where: 'parent_ref = ? AND is_deleted = 0',
            whereArgs: [folder],
          );
          for (final row in rows) {
            final id = row['id'] as String;
            if (!inside.add(id)) continue;
            dropped += await txn.delete(
              'outbox',
              where: "kind = 'write' AND object_id = ?",
              whereArgs: [id],
            );
            await txn.delete(
              'sync_conflicts',
              where: 'object_id = ?',
              whereArgs: [id],
            );
            await txn.update(
              'vault_objects',
              {'is_deleted': 1},
              where: 'id = ?',
              whereArgs: [id],
            );
            next.add(id);
          }
        }
        frontier = next;
      }
    });
    return dropped;
  }

  /// What this phone sent of [id] while it waits in the queue
  /// ([readyToSend]), as the pull reads it.
  Future<List<({int version, String hash})>> sentVersions(String id) async =>
      _sentVersions(await database, id);

  /// The highest version among them, if any.
  Future<int?> highestSentVersion(String id) async {
    final sent = [for (final s in await sentVersions(id)) s.version];
    return sent.isEmpty ? null : sent.reduce((a, b) => a > b ? a : b);
  }

  /// A folder deleted elsewhere back as [version] (a queued write on the
  /// tombstone it replaces, docs/SYNC_SINGLE_SOURCE.md point 4a). The queued
  /// work below it is queued again behind it: the server refuses an item
  /// in a deleted folder, so the folder goes out first.
  Future<void> reviveFolder(
    String id, {
    required Uint8List payload,
    required int version,
    required String payloadHash,
    required Uint8List clientSignature,
  }) async {
    final db = await database;
    await db.transaction((txn) async {
      await keepQueuedBase(txn, id); // web-p7 review 7 B1
      final revived = await txn.update(
        'vault_objects',
        {
          'payload': payload,
          'is_deleted': 0,
          'version': version,
          'payload_hash': payloadHash,
          'client_signature': clientSignature,
          'signer_id': null, // signed here
          'modified_at': DateTime.now().millisecondsSinceEpoch,
        },
        where: 'id = ? AND is_deleted = 1',
        whereArgs: [id],
      );
      if (revived == 0) return;
      await _queueBehind(txn, id);
      await keepKeyOfText?.call(txn, 'node', payload);
      final below = await txn.rawQuery(
        'SELECT o.object_id FROM outbox o JOIN vault_objects c '
        "ON o.kind = 'write' AND o.object_id = c.id "
        'WHERE c.parent_ref = ? ORDER BY o.seq',
        [id],
      );
      for (final row in below) {
        await _queueBehind(txn, row['object_id'] as String);
      }
    });
  }

  /// Get children of a parent node (entries or sub-folders).
  Future<List<Map<String, dynamic>>> getChildren(
    String parentRef,
    String objectType,
  ) async {
    final db = await database;
    return db.query(
      'vault_objects',
      columns: _rowColumns,
      where: 'parent_ref = ? AND object_type = ? AND is_deleted = 0',
      whereArgs: [parentRef, objectType],
    );
  }

  /// Get all objects (including deleted) for full sync comparison.
  Future<List<Map<String, dynamic>>> getAllObjects() async {
    final db = await database;
    return db.query(
      'vault_objects',
      columns: _rowColumns,
      orderBy: 'commit_seq ASC',
    );
  }

  /// The server copy held aside for [objectId], if any.
  Future<Map<String, dynamic>?> getSyncConflict(String objectId) async {
    final db = await database;
    final rows = await db.query(
      'sync_conflicts',
      where: 'object_id = ?',
      whereArgs: [objectId],
    );
    return rows.isEmpty ? null : rows.first;
  }

  /// Server copies held aside while a conflicting local object stays dirty,
  /// then (web-p7 review 2 B1) the queued changes whose push conflicted below
  /// a folder the pulls refused (field below_refused_folder; no server copy).
  Future<List<Map<String, dynamic>>> getSyncConflicts() async {
    final db = await database;
    return [
      ...await getSyncConflictShadows(),
      ...await belowRefusedConflictRows(db),
    ];
  }

  /// The server copies held aside only (the state hash counts them).
  Future<List<Map<String, dynamic>>> getSyncConflictShadows() async {
    final db = await database;
    return db.query('sync_conflicts', orderBy: 'detected_at ASC');
  }

  /// web-p7 review 2 B1: [id]'s queued write goes behind the others (the
  /// folders put back above it go out first); what was sent of it stays.
  Future<void> requeueBehind(String id) async {
    final db = await database;
    await db.transaction((txn) async {
      if (await _queued(txn, id)) await _queueBehind(txn, id);
    });
  }

  /// web-p7 review 2 B1, 'Use the server's version' of a new folder or item
  /// below a refused folder: it never reached the server and goes here.
  Future<void> dropNewBelowRefused(String id) async {
    final db = await database;
    await db.transaction((txn) async {
      await txn.delete('vault_objects', where: 'id = ?', whereArgs: [id]);
      await _dropWrite(txn, id);
      await dropBelowRefusedConflict(txn, id);
    });
  }

  /// R13 phone-check: [ids], made here and never sent, go together.
  Future<void> dropUnsent(List<String> ids) async {
    final db = await database;
    await db.transaction((txn) async {
      for (final id in ids) {
        await txn.delete('vault_objects', where: 'id = ?', whereArgs: [id]);
        await _dropWrite(txn, id);
        await _dropQuestion(txn, id);
      }
    });
  }

  /// web-p7 review 7 B1, B3: 'Use the server's version' of a change below a
  /// copy the pulls refused drops it: [id] becomes [held] again (the row it
  /// was when the change was queued, queued_base.dart). Nothing of the
  /// server's refused copy is taken.
  Future<void> dropChangeBelowRefused(
    String id,
    Map<String, Object?> held,
  ) async {
    final db = await database;
    await db.transaction((txn) async {
      await txn.insert(
        'vault_objects',
        held,
        conflictAlgorithm: ConflictAlgorithm.replace,
      );
      await _dropWrite(txn, id);
      await _dropQuestion(txn, id);
      await dropBelowRefusedConflict(txn, id);
      await forgetStateBeforeKeep(txn, id);
    });
  }

  /// R13 b3: [id]'s queued write leaves the outbox when it only changed the
  /// key: the row is the copy it was made of again. False for any other write.
  Future<bool> withdrawKeyOnly(String id) async {
    final db = await database;
    return db.transaction((txn) async {
      final rows = await txn.query(
        'vault_objects',
        columns: ['id', 'version', 'payload_hash'],
        where: 'id = ?',
        whereArgs: [id],
      );
      final base = await queuedBaseOf(txn, id);
      if (base == null || !await isKeyOnly(txn, rows.single)) return false;
      await txn.insert(
        'vault_objects',
        base,
        conflictAlgorithm: ConflictAlgorithm.replace,
      );
      await _dropWrite(txn, id);
      return true;
    });
  }

  /// Hold [serverRow] (a clean row: the verified server copy) aside as the
  /// conflict shadow of a local change of [localVersion] made on another
  /// version, as [applyPullAndCommitCheckpoint] does when a pull meets one.
  /// Sync redesign S4a: a full resync re-applies such an edit, and no later
  /// pull brings this copy again to tell.
  Future<void> holdServerCopyAside(
    Map<String, Object?> serverRow, {
    required int localVersion,
  }) async {
    final db = await database;
    await db.insert('sync_conflicts', {
      'object_id': serverRow['id'],
      'object_type': serverRow['object_type'],
      'local_version': localVersion,
      'server_version': serverRow['version'],
      'server_payload': serverRow['payload'],
      'server_payload_hash': serverRow['payload_hash'],
      'server_commit_seq': serverRow['commit_seq'],
      'detected_at': DateTime.now().millisecondsSinceEpoch,
      'server_row': encodeConflictServerRow({
        for (final entry in serverRow.entries)
          if (!const {
            'queued',
            'base_version',
            'base_hash',
          }.contains(entry.key))
            entry.key: entry.value,
      }),
    }, conflictAlgorithm: ConflictAlgorithm.replace);
  }

  /// Resolve a conflict with the verified server copy: it replaces the local
  /// change of that one object (clean), and the shadow goes. The checkpoint
  /// already authenticates exactly this copy. False when the shadow predates
  /// v6 and has no stored server row (only a full resync can take it then).
  Future<bool> takeServerConflictCopy(String objectId) async {
    final db = await database;
    return db.transaction((txn) async {
      final rows = await txn.query(
        'sync_conflicts',
        where: 'object_id = ?',
        whereArgs: [objectId],
      );
      final theirs = questionCopy(rows.firstOrNull);
      if (theirs == null) return false;
      await txn.insert(
        'vault_objects',
        theirs,
        conflictAlgorithm: ConflictAlgorithm.replace,
      );
      await _dropWrite(txn, objectId);
      await _dropQuestion(txn, objectId);
      return true;
    });
  }

  /// Resolve a conflict with this phone's change: it builds on the server copy
  /// from now on. Nothing is opened or sealed, so it also works while the
  /// folder's new key is not here; the sender gives it number and key. False
  /// as in [takeServerConflictCopy].
  Future<bool> buildOnServerConflictCopy(String objectId) async {
    final db = await database;
    return db.transaction((txn) async {
      final rows = await txn.query(
        'sync_conflicts',
        where: 'object_id = ?',
        whereArgs: [objectId],
      );
      final theirs = questionCopy(rows.firstOrNull);
      if (theirs == null) return false;
      await _buildOn(txn, theirs);
      return true;
    });
  }

  /// [objectId]'s change builds on [over], a copy the pulls refused or the
  /// server collected: named, not here. The copy it was made on stays kept
  /// for 'Use the server's version' ([dropChangeBelowRefused]).
  Future<void> buildOnNamedCopy(
    String objectId,
    ({int version, String hash}) over,
  ) async {
    final db = await database;
    await db.transaction((txn) async {
      await txn.update(
        'vault_objects',
        {'base_version': over.version, 'base_hash': over.hash},
        where: 'id = ? AND $queuedSql',
        whereArgs: [objectId],
      );
      await _dropQuestion(txn, objectId);
    });
  }

  Future<Map<String, dynamic>?> getKnownKey(String userId) async {
    final db = await database;
    final rows = await db.query(
      'known_keys',
      where: 'user_id = ?',
      whereArgs: [userId],
    );
    return rows.isEmpty ? null : rows.first;
  }

  Future<void> upsertKnownKey(Map<String, dynamic> key) async {
    final db = await database;
    await db.insert(
      'known_keys',
      key,
      conflictAlgorithm: ConflictAlgorithm.replace,
    );
  }

  // ── Sync state ──

  /// Get a raw sync-state value.
  Future<String?> getSyncState(String key) async {
    final db = await database;
    final results = await db.query(
      'sync_state',
      where: 'key = ?',
      whereArgs: [key],
    );
    return results.isEmpty ? null : results.first['value'] as String;
  }

  /// Get the last synced commit_seq.
  Future<int> getLastCommitSeq() async {
    final db = await database;
    final results = await db.query(
      'sync_state',
      where: 'key = ?',
      whereArgs: ['last_commit_seq'],
    );
    if (results.isEmpty) return 0;
    return int.tryParse(results.first['value'] as String) ?? 0;
  }

  /// Set the last synced commit_seq.
  Future<void> setLastCommitSeq(int seq) async {
    final db = await database;
    await db.insert('sync_state', {
      'key': 'last_commit_seq',
      'value': seq.toString(),
    }, conflictAlgorithm: ConflictAlgorithm.replace);
  }

  /// Atomically apply a complete pull response and its authenticated
  /// checkpoint. Only here an unsent change ends or gets another base
  /// ([pulledDecision]). [userId]: this account, to know its own copies.
  Future<List<Map<String, dynamic>>> applyPullAndCommitCheckpoint({
    required List<Map<String, Object?>> objects,
    required int seq,
    required String checkpointKey,
    required String encryptedCheckpoint,
    String? userId,
  }) async {
    final db = await database;
    return db.transaction((txn) async {
      final conflicts = <Map<String, dynamic>>[];
      for (final object in objects) {
        final id = object['id']! as String;
        final localRows = await txn.query(
          'vault_objects',
          columns: [
            'id',
            'version',
            '$queuedSql AS queued',
            'payload_hash',
            'parent_ref',
            'is_deleted',
            'base_version',
            'base_hash',
          ],
          where: 'id = ?',
          whereArgs: [id],
        );
        final local = localRows.firstOrNull ?? const <String, Object?>{};
        final mine = userId != null && object['signer_id'] == userId;
        final String decision;
        if (local['queued'] != 1) {
          decision = 'apply';
        } else if (object['object_type'] == 'dek' && mine) {
          // A key carries nothing typed: the one this account signed is it.
          decision = 'sent';
        } else {
          final sent = await _sentVersions(txn, id);
          decision = pulledDecision(
            local,
            await madeFrom(txn, local),
            object,
            ownEarlierPush:
                mine &&
                sent.any(
                  (s) =>
                      s.version == object['version'] &&
                      s.hash == object['payload_hash'],
                ),
          );
        }
        if (decision == 'keep_unsent') {
          continue; // The unsent edit builds on this copy.
        }
        if (decision == 'adopt_as_base') {
          // This phone's push, and typed on since: the edit is a change of
          // that copy and goes out with it as its base.
          await _buildOn(txn, object);
          continue;
        }
        // R13 b3: a write that only changed the key gives way.
        if (decision == 'conflict' && !await isKeyOnly(txn, local)) {
          final localVersion = localRows.first['version']! as int;
          final serverVersion = object['version']! as int;
          await txn.insert('sync_conflicts', {
            'object_id': id,
            'object_type': object['object_type'],
            'local_version': localVersion,
            'server_version': serverVersion,
            'server_payload': object['payload'],
            'server_payload_hash': object['payload_hash'],
            'server_commit_seq': object['commit_seq'],
            'detected_at': DateTime.now().millisecondsSinceEpoch,
            'server_row': encodeConflictServerRow(object),
          }, conflictAlgorithm: ConflictAlgorithm.replace);
          conflicts.add({
            'id': id,
            'object_type': object['object_type'],
            'local_version': localVersion,
            'server_version': serverVersion,
          });
          continue;
        }

        await txn.insert(
          'vault_objects',
          asServerCopy(object),
          conflictAlgorithm: ConflictAlgorithm.replace,
        );
        await _dropWrite(txn, id);
        await _dropQuestion(txn, id);
      }
      await txn.insert('sync_state', {
        'key': checkpointKey,
        'value': encryptedCheckpoint,
      }, conflictAlgorithm: ConflictAlgorithm.replace);
      await txn.insert('sync_state', {
        'key': 'last_commit_seq',
        'value': seq.toString(),
      }, conflictAlgorithm: ConflictAlgorithm.replace);
      return conflicts;
    });
  }

  /// Atomically replace the complete local ciphertext snapshot after a verified
  /// explicit full resync. Dirty rows and conflict shadows (of all but the
  /// queued rows among [objects]) are removed only in the same transaction
  /// that stores the new checkpoint and sequence. [kept]:
  /// those of [objects] that stay as this phone held them.
  /// R1 (review C11): the mirror only; the kept keys (key_store) stay, and
  /// SyncService kept what the mirror opened before this runs.
  Future<void> replaceSnapshotAndCommitCheckpoint({
    required List<Map<String, Object?>> objects,
    List<Map<String, dynamic>> kept = const [],
    required int seq,
    required String checkpointKey,
    required String encryptedCheckpoint,
  }) async {
    final db = await database;
    final unsent = {
      for (final object in objects)
        if (object['queued'] == 1) object['id'],
    };
    await db.transaction((txn) async {
      await txn.delete('vault_objects');
      // A change that stays keeps what belongs to it: its place in the queue,
      // what was sent of it, the copy it was made on and its open question.
      final ids = await txn.rawQuery(
        "SELECT object_id FROM outbox WHERE kind = 'write' "
        'UNION SELECT object_id FROM sync_conflicts',
      );
      for (final id in ids.map((row) => row['object_id']! as String)) {
        if (unsent.contains(id)) continue;
        await _dropWrite(txn, id);
        await _dropQuestion(txn, id);
      }
      await noteKeptThroughResync(txn, kept);
      for (final object in objects) {
        final queued = object['queued'] == 1;
        await txn.insert(
          'vault_objects',
          queued
              ? {
                  for (final entry in object.entries)
                    if (entry.key != 'queued') entry.key: entry.value,
                }
              : asServerCopy(object),
          conflictAlgorithm: ConflictAlgorithm.abort,
        );
        if (queued) await _queueWrite(txn, object['id']! as String);
      }
      await txn.insert('sync_state', {
        'key': checkpointKey,
        'value': encryptedCheckpoint,
      }, conflictAlgorithm: ConflictAlgorithm.replace);
      await txn.insert('sync_state', {
        'key': 'last_commit_seq',
        'value': seq.toString(),
      }, conflictAlgorithm: ConflictAlgorithm.replace);
    });
  }

  /// Atomically store DEK wraps moved to a new KEK and the checkpoint
  /// re-encrypted under it (taking over a password change), plus [settings]
  /// that must land together with them, and what [alsoInTransaction] writes
  /// (the key store's re-wrap, D2).
  Future<void> applyLocalRekey({
    required List<Map<String, dynamic>> rows,
    String? checkpointKey,
    String? encryptedCheckpoint,
    Map<String, String> settings = const {},
    Future<void> Function(Transaction txn)? alsoInTransaction,
  }) async {
    final db = await database;
    await db.transaction((txn) async {
      // D2: the kept keys move with the DEK rows, in this transaction.
      if (alsoInTransaction != null) await alsoInTransaction(txn);
      for (final row in rows) {
        await txn.update(
          'vault_objects',
          {
            'payload': row['payload'],
            'payload_hash': row['payload_hash'],
            'client_signature': row['client_signature'],
          },
          where: 'id = ?',
          whereArgs: [row['id']],
        );
      }
      if (checkpointKey != null && encryptedCheckpoint != null) {
        await txn.insert('sync_state', {
          'key': checkpointKey,
          'value': encryptedCheckpoint,
        }, conflictAlgorithm: ConflictAlgorithm.replace);
      }
      for (final setting in settings.entries) {
        await txn.insert('settings', {
          'key': setting.key,
          'value': setting.value,
        }, conflictAlgorithm: ConflictAlgorithm.replace);
      }
    });
  }

  // ── Outbox operations ──

  /// The unsent folder or item [opened] (its row as it was read) goes out as
  /// [form]: stored so, with what is sent of it (version, payload hash; as the
  /// desktop's object_sent_version), in one transaction. A pulled copy that is
  /// one of them is this phone's own push, not another device's write. The
  /// record leaves with the write. False: the row is another one by now
  /// (typed on meanwhile), and nothing is stored or sent.
  Future<bool> readyToSend(
    Map<String, dynamic> opened,
    Map<String, dynamic> form,
  ) async {
    final id = opened['id'] as String;
    final version = form['version'] as int;
    final hash = form['payload_hash'] as String;
    final db = await database;
    return db.transaction((txn) async {
      final stored = await txn.update(
        'vault_objects',
        {
          for (final column in const [
            'payload',
            'parent_ref',
            'version',
            'payload_hash',
            'client_signature',
          ])
            column: form[column],
          'signer_id': null, // signed here
        },
        where:
            'id = ? AND version = ? AND payload_hash IS ? AND is_deleted = ? '
            'AND $queuedSql',
        whereArgs: [
          id,
          opened['version'],
          opened['payload_hash'],
          opened['is_deleted'],
        ],
      );
      if (stored == 0) return false;
      final sent = [
        for (final s in await _sentVersions(txn, id))
          if (!(s.version == version && s.hash == hash)) s,
        (version: version, hash: hash),
      ];
      await txn.update(
        'outbox',
        {
          'body': jsonEncode([
            for (final s in sent.skip(sent.length > 8 ? sent.length - 8 : 0))
              [s.version, s.hash],
          ]),
        },
        where: "kind = 'write' AND object_id = ?",
        whereArgs: [id],
      );
      await keepKeyOfText?.call(
        txn,
        form['object_type'] as String,
        form['payload'] as Uint8List,
      );
      return true;
    });
  }

  /// The state of the queued operation [kind], or null when none waits.
  Future<String?> outboxOperation(String kind) async {
    final db = await database;
    final rows = await db.query(
      'outbox',
      columns: ['body'],
      where: "kind = ? AND object_id = ''",
      whereArgs: [kind],
    );
    return rows.isEmpty ? null : rows.first['body'] as String?;
  }

  /// Queue [kind] with [body], or move a queued one on to [body] in its place.
  Future<void> putOutboxOperation(String kind, String body) async {
    final db = await database;
    await db.transaction((txn) async {
      final updated = await txn.update(
        'outbox',
        {'body': body},
        where: "kind = ? AND object_id = ''",
        whereArgs: [kind],
      );
      if (updated == 0) {
        await txn.insert('outbox', {
          'kind': kind,
          'object_id': '',
          'body': body,
        });
      }
    });
  }

  Future<void> dropOutboxOperation(String kind) async {
    final db = await database;
    await db.delete(
      'outbox',
      where: "kind = ? AND object_id = ''",
      whereArgs: [kind],
    );
  }

  // ── Settings ──

  /// Get a setting value.
  Future<String?> getSetting(String key) async {
    final db = await database;
    final results = await db.query(
      'settings',
      where: 'key = ?',
      whereArgs: [key],
    );
    return results.isEmpty ? null : results.first['value'] as String;
  }

  /// Set a setting value.
  Future<void> setSetting(String key, String value) async {
    final db = await database;
    await db.insert('settings', {
      'key': key,
      'value': value,
    }, conflictAlgorithm: ConflictAlgorithm.replace);
  }

  Future<void> deleteSetting(String key) async {
    final db = await database;
    await db.delete('settings', where: 'key = ?', whereArgs: [key]);
  }

  /// Review c78fd19: drop the team log copy ([recordsSetting]) and the
  /// checkpoint's pin of it ([encryptedCheckpoint]) together. Review 8bc70f7
  /// M2: the queued writes of [dropWrites] go with them, and [resyncSetting]
  /// marks that the next pull must be a full resync.
  Future<void> leaveTeamLog({
    required String recordsSetting,
    required String checkpointKey,
    required String? encryptedCheckpoint,
    List<String> dropWrites = const [],
    required String resyncSetting,
  }) async {
    final db = await database;
    await db.transaction((txn) async {
      await txn.delete(
        'settings',
        where: 'key = ?',
        whereArgs: [recordsSetting],
      );
      for (final id in dropWrites) {
        await _dropWrite(txn, id);
      }
      if (dropWrites.isNotEmpty) {
        await txn.insert('settings', {
          'key': resyncSetting,
          'value': '1',
        }, conflictAlgorithm: ConflictAlgorithm.replace);
      }
      if (encryptedCheckpoint != null) {
        await txn.insert('sync_state', {
          'key': checkpointKey,
          'value': encryptedCheckpoint,
        }, conflictAlgorithm: ConflictAlgorithm.replace);
      }
    });
  }

  /// Delete the entire database (for logout/wipe).
  Future<void> deleteDatabase() async {
    final path = await vaultDbPath();
    await close();
    await databaseFactory.deleteDatabase(path);
  }
}

/// A local edit found another version stored than the one it was made on
/// (R16-M1); nothing was written.
class StaleRowException implements Exception {
  final String id;
  final int expected;
  final int? current;
  const StaleRowException(this.id, this.expected, this.current);

  @override
  String toString() =>
      'Object $id changed meanwhile (edited v$expected, now v$current)';
}
