// R1 on the phone (docs/ROOT_CAUSE_PLAN.md INV-7; plan 3.7 / WP10, review
// C11): the key material this phone opened under authority, kept
// append-only. The mirror (vault_objects: dek rows, archives, envelopes)
// follows the server, and a full resync replaces all of it
// (DatabaseService.replaceSnapshotAndCommitCheckpoint): a key the phone held
// only through a row the server no longer serves was gone for good, and so
// were the folders sealed with it (the x1 class the desktop closed with
// src/sezam/vault/key_store.py). The same rules as the desktop's store:
//
// * a row is written only for bytes VaultService opened through its
//   authority checks (the trusted team log lets this account hold the key);
//   it is written on write paths only (end of a pull, before a full resync,
//   before the KEK or the identity changes, and in the transaction that
//   stores a text typed here), never by a read; an unlock writes one only
//   when the phone locked itself before that text was stored;
// * nothing deletes or replaces a row (the triggers below); a second key
//   under a held id is a new row: quarantined when a held row matches the
//   confirmed log, held but inert otherwise (review C7);
// * using a row is the core's decision (held_key_use, INV-9), against the
//   trusted log and the record the key was kept under, every time: a key the
//   log no longer lets this account hold, a fork's binding and a quarantined
//   row open nothing;
// * sealing never reads the store: the key a write goes out under is the
//   log's current key of its folder (resolveWriteDekId), and the server and
//   every client refuse an old generation (item_refusal). A removed member
//   who keeps its keys gains no write (D3);
// * a password change re-wraps every row under the new KEK in the same
//   transaction as the DEK rows (D2: the old password opens nothing).

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto_pkg;
import 'package:sodium_libs/sodium_libs_sumo.dart' show SodiumException;
import 'package:sqflite/sqflite.dart';

import 'crypto_service.dart';
import 'sync_core.dart';

/// How a kept key was first opened (core/src/key_store.rs SOURCES).
const keyStoreSources = {'kek', 'envelope', 'archive', 'created', 'import'};

/// Review C7: ids under which two different keys were opened (a forked or
/// forged log); settings key, JSON {dek id: first seen ms}.
const keyStoreConflictsSetting = 'key_store_conflicts';

const _wrapContext = 'sezam/key-store/wrap/v1';
const _macContext = 'sezam/key-store/mac/v1';
const _keyLength = 32;

/// The table and its triggers (as the desktop's schema.KEY_STORE_SQL). A
/// row changes only its wrap, and only inside [rewrapKeyStore]'s transaction
/// (the permit row in key_store_rewrap exists only there; sqflite has no
/// connection-local SQL function as the desktop's sezam_key_store_rewrap()).
const keyStoreSchema = <String>[
  '''
  CREATE TABLE IF NOT EXISTS key_store (
    slot          INTEGER PRIMARY KEY AUTOINCREMENT,
    id            TEXT NOT NULL,
    conflict_of   INTEGER,
    wrapped       BLOB NOT NULL,
    kek_id        TEXT NOT NULL,
    key_mac       TEXT NOT NULL,
    source        TEXT NOT NULL CHECK (source IN
                    ('kek', 'envelope', 'archive', 'created', 'import')),
    team_genesis  TEXT,
    team_folder   TEXT,
    team_author   TEXT,
    kept_at       INTEGER NOT NULL,
    state         TEXT NOT NULL DEFAULT 'held'
                    CHECK (state IN ('held', 'quarantined')),
    why           TEXT
  )''',
  'CREATE UNIQUE INDEX IF NOT EXISTS key_store_key ON key_store(id, key_mac)',
  'CREATE INDEX IF NOT EXISTS key_store_id ON key_store(id)',
  'CREATE TABLE IF NOT EXISTS key_store_rewrap (open INTEGER NOT NULL)',
  '''
  CREATE TRIGGER IF NOT EXISTS key_store_insert_once BEFORE INSERT ON key_store
    WHEN EXISTS (SELECT 1 FROM key_store WHERE slot = NEW.slot)
      OR EXISTS (SELECT 1 FROM key_store WHERE id = NEW.id
                 AND key_mac = NEW.key_mac)
      OR (NEW.conflict_of IS NULL
          AND EXISTS (SELECT 1 FROM key_store WHERE id = NEW.id))
      OR (NEW.conflict_of IS NOT NULL AND NOT EXISTS (
          SELECT 1 FROM key_store WHERE slot = NEW.conflict_of
          AND id = NEW.id AND conflict_of IS NULL))
    BEGIN SELECT RAISE(ABORT,
      'R1: key_store is append-only (a kept key is never replaced)'); END''',
  '''
  CREATE TRIGGER IF NOT EXISTS key_store_no_delete BEFORE DELETE ON key_store
    BEGIN SELECT RAISE(ABORT, 'R1: key_store is append-only'); END''',
  '''
  CREATE TRIGGER IF NOT EXISTS key_store_fixed BEFORE UPDATE ON key_store
    WHEN NEW.slot IS NOT OLD.slot OR NEW.id IS NOT OLD.id
      OR NEW.conflict_of IS NOT OLD.conflict_of OR NEW.source IS NOT OLD.source
      OR NEW.kept_at IS NOT OLD.kept_at
      OR (OLD.state = 'quarantined' AND NEW.state IS NOT 'quarantined')
      OR (NEW.why IS NOT OLD.why
          AND NOT (OLD.state = 'held' AND NEW.state = 'quarantined'))
      OR NEW.team_genesis IS NOT OLD.team_genesis
      OR NEW.team_folder IS NOT OLD.team_folder
      OR NEW.team_author IS NOT OLD.team_author
      OR ((NEW.wrapped IS NOT OLD.wrapped OR NEW.kek_id IS NOT OLD.kek_id
           OR NEW.key_mac IS NOT OLD.key_mac)
          AND NOT EXISTS (SELECT 1 FROM key_store_rewrap))
    BEGIN SELECT RAISE(ABORT,
      'R1: a kept key changes only its wrap, in a re-wrap'); END''',
];

/// Creates the store in [db] (a new vault, or the 10 -> 11 upgrade).
Future<void> createKeyStore(DatabaseExecutor db) async {
  for (final sql in keyStoreSchema) {
    await db.execute(sql);
  }
}

/// The folder.key record of the confirmed log that names a key.
typedef KeyBinding = ({String genesis, String folder, String author});

/// Whether this phone may use a kept row now: the core decides (INV-9,
/// core/src/key_store.rs; the desktop asks the same op). Its answer:
/// {'use': 'open' | 'inert' | 'quarantined', 'reason'?}; throws
/// [SyncCoreRefusal] on an unknown source or state.
Map<String, Object?> heldKeyUse(
  Map<String, Object?> entry,
  Map<String, Object?>? named,
  String user,
) => Map<String, Object?>.from(
  syncCore('held_key_use', {'entry': entry, 'named': named, 'user': user})
      as Map,
);

/// What the core reads of a kept row.
Map<String, Object?> keptEntry(Map<String, Object?> row) => {
  'source': row['source'],
  'genesis': row['team_genesis'],
  'folder': row['team_folder'],
  'author': row['team_author'],
  'state': row['state'],
};

Uint8List _subkey(Uint8List kek, String context) => Uint8List.fromList(
  crypto_pkg.Hmac(crypto_pkg.sha256, kek).convert(utf8.encode(context)).bytes,
);

List<int> _field(String? value) {
  final raw = value == null ? const <int>[] : utf8.encode(value);
  final length = raw.length;
  return [
    value == null ? 0 : 1,
    (length >> 24) & 0xff,
    (length >> 16) & 0xff,
    (length >> 8) & 0xff,
    length & 0xff,
    ...raw,
  ];
}

/// What the wrap and the MAC bind besides the key (review C5b): its id, the
/// KEK, how it was first opened and the record it was kept under. Byte for
/// byte the desktop's key_store._binding.
Uint8List keyStoreAad(
  String dekId,
  String kekId,
  String source,
  KeyBinding? binding,
) => Uint8List.fromList([
  ...utf8.encode(_wrapContext),
  for (final value in [
    dekId,
    kekId,
    source,
    binding?.genesis,
    binding?.folder,
    binding?.author,
  ])
    ..._field(value),
]);

String _mac(Uint8List kek, Uint8List aad, Uint8List raw) {
  final subkey = _subkey(kek, _macContext);
  return crypto_pkg.Hmac(
    crypto_pkg.sha256,
    subkey,
  ).convert([...aad, ...raw]).toString();
}

bool _same(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var difference = 0;
  for (var i = 0; i < a.length; i++) {
    difference |= a[i] ^ b[i];
  }
  return difference == 0;
}

bool _sameText(String a, String b) => _same(
  Uint8List.fromList(utf8.encode(a)),
  Uint8List.fromList(utf8.encode(b)),
);

KeyBinding? _rowBinding(Map<String, Object?> row) {
  final genesis = row['team_genesis'];
  if (genesis is! String) return null;
  return (
    genesis: genesis,
    folder: row['team_folder']! as String,
    author: row['team_author']! as String,
  );
}

/// [raw] sealed for the store under [kek]: (wrapped, key_mac).
({Uint8List wrapped, String mac}) sealKept(
  CryptoService crypto,
  Uint8List kek,
  String kekId,
  String dekId,
  Uint8List raw,
  String source,
  KeyBinding? binding,
) {
  final aad = keyStoreAad(dekId, kekId, source, binding);
  final nonce = crypto.randomBytes(crypto.aeadNonceBytes);
  final sealed = crypto.aeadEncrypt(
    plaintext: raw,
    additionalData: aad,
    nonce: nonce,
    key: _subkey(kek, _wrapContext),
  );
  return (
    wrapped: Uint8List.fromList([...nonce, ...sealed]),
    mac: _mac(kek, aad, raw),
  );
}

/// The key of [row] under [kek], or null (another KEK, a damaged or rebound
/// row: the AEAD and the MAC bind every column the decision reads).
Uint8List? openKept(
  CryptoService crypto,
  Uint8List kek,
  Map<String, Object?> row,
) {
  final blob = row['wrapped'];
  if (blob is! Uint8List || blob.length <= crypto.aeadNonceBytes) return null;
  final aad = keyStoreAad(
    row['id']! as String,
    row['kek_id']! as String,
    row['source']! as String,
    _rowBinding(row),
  );
  final Uint8List raw;
  try {
    raw = crypto.aeadDecrypt(
      ciphertext: Uint8List.sublistView(blob, crypto.aeadNonceBytes),
      additionalData: aad,
      nonce: Uint8List.sublistView(blob, 0, crypto.aeadNonceBytes),
      key: _subkey(kek, _wrapContext),
    );
  } on SodiumException {
    return null; // another KEK, or a damaged row
  }
  final mac = row['key_mac'];
  if (raw.length != _keyLength ||
      mac is! String ||
      !_sameText(_mac(kek, aad, raw), mac)) {
    crypto.zeroize(raw);
    return null;
  }
  return raw;
}

/// The kek_id of a row wrapped under [kek]: the vault's KEK id and a
/// fingerprint of the KEK itself. The phone's kek_dek_id stays the same
/// through a password change, the KEK does not: a re-wrap changes the row's
/// kek_id with its MAC, as on the desktop (the state machine's
/// no_device_loses_key_material reads it so).
String keyStoreKekId(String kekDekId, Uint8List kek) =>
    '$kekDekId:${crypto_pkg.Hmac(crypto_pkg.sha256, kek).convert(utf8.encode('sezam/key-store/kek-id/v1')).toString().substring(0, 16)}';

/// Every kept row of [dekId], oldest first.
Future<List<Map<String, Object?>>> keptRows(
  DatabaseExecutor db,
  String dekId,
) =>
    db.query('key_store', where: 'id = ?', whereArgs: [dekId], orderBy: 'slot');

/// Keep [raw] as [dekId]: 'kept', 'same' (held already), 'conflict' (another
/// key under this id, review C7) or 'skipped'. [binding]: the record the
/// confirmed log names it under now (null: none, or an own key whose record
/// is another account's, review C5a). [matchesLog] tells whether a row would
/// open under the confirmed log's record now. Only a newcomer is ever
/// quarantined, and only when a held row matches the log; the rows kept
/// before keep their state.
Future<String> keepKey(
  DatabaseExecutor db, {
  required CryptoService crypto,
  required Uint8List kek,
  required String kekId,
  required String dekId,
  required Uint8List raw,
  required String source,
  required KeyBinding? binding,
  required bool Function(Map<String, Object?> entry) matchesLog,
}) async {
  if (!keyStoreSources.contains(source) || raw.length != _keyLength) {
    return 'skipped';
  }
  final rows = await keptRows(db, dekId);
  for (final row in rows) {
    final held = openKept(crypto, kek, row);
    if (held == null) continue;
    final same = _same(held, raw);
    crypto.zeroize(held);
    if (same) return 'same';
  }
  final sealed = sealKept(crypto, kek, kekId, dekId, raw, source, binding);
  final now = DateTime.now().millisecondsSinceEpoch;
  final values = <String, Object?>{
    'id': dekId,
    'wrapped': sealed.wrapped,
    'kek_id': kekId,
    'key_mac': sealed.mac,
    'source': source,
    'team_genesis': binding?.genesis,
    'team_folder': binding?.folder,
    'team_author': binding?.author,
    'kept_at': now,
  };
  if (rows.isEmpty) {
    await db.insert('key_store', values);
    return 'kept';
  }
  final newcomer = {
    'source': source,
    'genesis': binding?.genesis,
    'folder': binding?.folder,
    'author': binding?.author,
    'state': 'held',
  };
  final newMatches = matchesLog(newcomer);
  final oldMatches = rows.any(
    (row) => row['state'] == 'held' && matchesLog(keptEntry(row)),
  );
  // Review C7: a row kept before is never quarantined by what comes later; it
  // opens only while the confirmed log names its record. The newcomer is
  // quarantined when a kept row matches the log; neither matching, it is
  // held and inert too and the next log change chooses.
  await db.insert('key_store', {
    ...values,
    'conflict_of': rows.first['slot'],
    'state': oldMatches ? 'quarantined' : 'held',
    'why': oldMatches
        ? 'a second key under an id this device already holds'
        : null,
  });
  if (!(newMatches || oldMatches)) {
    final noted = await db.query(
      'settings',
      where: 'key = ?',
      whereArgs: [keyStoreConflictsSetting],
    );
    final conflicts = noted.isEmpty
        ? <String, dynamic>{}
        : jsonDecode(noted.first['value']! as String) as Map<String, dynamic>;
    conflicts.putIfAbsent(dekId, () => now);
    await db.insert('settings', {
      'key': keyStoreConflictsSetting,
      'value': jsonEncode(conflicts),
    }, conflictAlgorithm: ConflictAlgorithm.replace);
  }
  return 'conflict';
}

/// The kept key [dekId] when exactly one of its rows may be used now (the
/// core: [named] is the confirmed log's record of it, with may_use whether
/// the log lets this account hold it; null when the log does not name it).
/// Two usable rows open nothing (fail closed). Not cached by the caller
/// beyond one load.
Future<Uint8List?> openHeldKey(
  DatabaseExecutor db, {
  required CryptoService crypto,
  required Uint8List kek,
  required String dekId,
  required Map<String, Object?>? named,
  required String user,
}) async {
  final usable = [
    for (final row in await keptRows(db, dekId))
      if (heldKeyUse(keptEntry(row), named, user)['use'] == 'open') row,
  ];
  if (usable.length != 1) return null;
  return openKept(crypto, kek, usable.single);
}

/// Ids of every kept row.
Future<Set<String>> keptIds(DatabaseExecutor db) async => {
  for (final row in await db.query(
    'key_store',
    columns: ['id'],
    distinct: true,
  ))
    row['id']! as String,
};

/// D2: every row under [oldKek] goes under [newKek], in the caller's
/// transaction (the password change's), so the old password opens none of
/// them. A row neither opens stays as it is (it opens nothing with either);
/// one already under [newKek] (a resumed move) too.
Future<int> rewrapKeyStore(
  Transaction txn, {
  required CryptoService crypto,
  required Uint8List oldKek,
  required Uint8List newKek,
}) async {
  var moved = 0;
  await txn.insert('key_store_rewrap', {'open': 1});
  for (final row in await txn.query('key_store', orderBy: 'slot')) {
    final raw = openKept(crypto, oldKek, row);
    if (raw == null) continue;
    final kekId = keyStoreKekId(
      (row['kek_id']! as String).split(':').first,
      newKek,
    );
    final sealed = sealKept(
      crypto,
      newKek,
      kekId,
      row['id']! as String,
      raw,
      row['source']! as String,
      _rowBinding(row),
    );
    crypto.zeroize(raw);
    await txn.update(
      'key_store',
      {'wrapped': sealed.wrapped, 'kek_id': kekId, 'key_mac': sealed.mac},
      where: 'slot = ?',
      whereArgs: [row['slot']],
    );
    moved++;
  }
  await txn.delete('key_store_rewrap');
  return moved;
}
