/// Sezam SyncService — delta sync with the server.
///
/// Implements:
///   - Challenge-response authentication -> JWT
///   - Delta push (dirty objects -> server)
///   - Delta pull (server -> local DB)
///   - Ed25519 signatures on pushed objects
///   - The checkpoint as the only pull state (no ETag / 304)
///
/// Protocol matches server/app/routers/sync.py and auth.py.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show debugPrint, visibleForTesting;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:http/http.dart' as http;
import 'package:path/path.dart' as p;
import 'package:shared_preferences/shared_preferences.dart';
import 'package:sqflite/sqflite.dart' show DatabaseExecutor;

import '../models/vault_models.dart';
import 'auth_service.dart';
import 'below_refused.dart';
import 'crypto_service.dart';
import 'database_service.dart';
import 'key_store.dart';
import 'key_rotation.dart';
import 'key_vouchers.dart';
import 'queued_base.dart';
import 'sync_checkpoint.dart';
import 'sync_core.dart';
import 'sync_limits.dart';
import 'team_log.dart';
import 'team_log_client.dart';
import 'timeout_client.dart';
import 'unsent_changes.dart';
import 'vault_service.dart';
import 'write_authority.dart';

class CanonicalAuditRecord {
  final String id;
  final String actorId;
  final List<String> parentIds;
  final String action;
  final int timestamp;
  final Uint8List encryptedDetails;
  final Uint8List signature;

  const CanonicalAuditRecord({
    required this.id,
    required this.actorId,
    required this.parentIds,
    required this.action,
    required this.timestamp,
    required this.encryptedDetails,
    required this.signature,
  });
}

/// The complete, canonical audit record a pulled sync object carries: the
/// core's parse (docs/CORE_UNIFICATION.md U6d).
CanonicalAuditRecord parseCanonicalAuditRecord(
  String objectId,
  Uint8List payload,
  int version, {
  bool isDeleted = false,
}) {
  late Map<String, dynamic> parsed;
  try {
    parsed =
        syncCore('audit_parse', {
              'id': objectId,
              'version': version,
              'is_deleted': isDeleted,
              'payload': bytesToHex(payload),
            })
            as Map<String, dynamic>;
  } on SyncCoreRefusal catch (e) {
    throw SyncIntegrityException('REJECT audit $objectId — ${e.message}');
  }
  final timestamp = parsed['timestamp'];
  if (timestamp is! int) {
    // Above 2**63 - 1, which a Dart int does not hold.
    throw SyncIntegrityException(
      'REJECT audit $objectId — invalid audit fields',
    );
  }
  return CanonicalAuditRecord(
    id: objectId,
    actorId: parsed['actor_id'] as String,
    parentIds: (parsed['parent_ids'] as List).cast<String>(),
    action: parsed['action'] as String,
    timestamp: timestamp,
    encryptedDetails: hexToBytes(parsed['encrypted_details'] as String),
    signature: hexToBytes(parsed['signature'] as String),
  );
}

/// The bytes the actor's key signs (the core's audit message, U6d).
Uint8List buildAuditCanonical(CanonicalAuditRecord record) => hexToBytes(
  syncCore('audit_message', {
        'id': record.id,
        'actor_id': record.actorId,
        'parent_ids': record.parentIds,
        'action': record.action,
        'timestamp': record.timestamp,
        'encrypted_details': bytesToHex(record.encryptedDetails),
      })
      as String,
);

/// Every parent present and no cycle (the core's audit DAG check, U6d).
void validateAuditDag(Iterable<CanonicalAuditRecord> records) {
  try {
    syncCore('audit_dag', {
      'records': [
        for (final r in records) {'id': r.id, 'parent_ids': r.parentIds},
      ],
    });
  } on SyncCoreRefusal catch (e) {
    throw SyncIntegrityException('REJECT audit DAG — ${e.message}');
  }
}

/// Whether a local row belongs to the server state the sync checkpoint
/// authenticates. A local object the server has never confirmed (created
/// offline, or its push failed) has no commit_seq yet; hashing it would fail
/// the next pull closed with STATE MISMATCH.
bool isServerConfirmedRow(Map<String, dynamic> row) =>
    !(row['queued'] == 1 && row['commit_seq'] == null);

/// After a 410, the folders and items the server held once and left out of
/// its list from 0 ([served]). R12-N1 (review 12 of d70aba5): that list is
/// unsigned and proves no delete (a server left items out and the phone
/// deleted them, folders too). They stay and are named
/// ([notServedWarning]). The core decides (pull.rs not_served,
/// tests/vectors/not_served.json), as on the desktop.
Set<String> notServedRows(
  List<Map<String, dynamic>> rows,
  Set<String> served,
) => {
  ...(syncCore('not_served', {
            'held': [
              for (final row in rows)
                {
                  'id': row['id'],
                  'object_type': row['object_type'],
                  'queued': row['queued'] == 1,
                  'is_deleted': row['is_deleted'] == 1,
                  'confirmed': row['commit_seq'] != null,
                },
            ],
            'served': served.toList(),
          })
          as List)
      .cast<String>(),
};

/// Of the [held] rows, the copies [own] says this account signed that the
/// server's confirmed rows ([served]) lack, hold older, or hold with other
/// content (review 12 N3: a conflict, base none); the core decides
/// (pull.rs lost_by_server, tests/vectors/lost_by_server.json).
List<Map<String, Object?>> lostByServerRows(
  List<Map<String, dynamic>> held,
  List<Map<String, dynamic>> served,
  bool Function(Map<String, dynamic> row) own,
) =>
    (syncCore('lost_by_server', {
              'held': [
                for (final row in held)
                  {
                    'id': row['id'],
                    'version': row['version'],
                    'is_deleted': (row['is_deleted'] as int? ?? 0) != 0,
                    'own': own(row),
                    'hash': row['payload_hash'] ?? '',
                  },
              ],
              'served': [
                for (final row in served)
                  if (isServerConfirmedRow(row))
                    {
                      'id': row['id'],
                      'version': row['version'],
                      'hash': row['payload_hash'] ?? '',
                    },
              ],
            })
            as List<Object?>)
        .cast<Map<String, Object?>>();

/// May a pull [reply] be applied: the core decides (core/src/gate.rs), as on
/// the desktop and the web (tests/vectors/rollback_gate.json). [gone]: the
/// server answered 410.
Object? pullGate(
  int lastSeq,
  Object? checkToken,
  Map reply, {
  required bool rollbackPending,
  required bool recheck,
  bool gone = false,
}) {
  final head = reply['head_commit_seq'];
  return (syncCore('gate', {
        'checkpoint': {'seq': lastSeq, 'anchor_token': checkToken},
        'reply': {
          'gone': gone,
          'head_commit_seq': head is int ? head : null,
          'check_token': reply['check_token'],
        },
        'rollback_pending': rollbackPending,
        'recheck': recheck,
      })
      as Map<String, Object?>)['gate'];
}

/// Where deltas resume after an applied pull: the core's next_cursor (from
/// the GC floor after a pull from 0, never past the server's head;
/// tests/vectors/next_cursor.json).
int nextCursorAfter(int lastSeq, int maxSeq, Object? floor, Object? head) =>
    syncCore('next_cursor', {
          'last_seq': lastSeq,
          'max_commit_seq': maxSeq,
          'gc_floor_seq': floor is int ? floor : 0,
          'head_commit_seq': head is int ? head : null,
        })
        as int;

/// Local owner_id of a pulled object whose signature already verified. A DEK
/// is wrapped under its owner's KEK, so its owner is the user whose signature
/// verified — never the server's unsigned owner_id. A forged one would hide
/// our own DEK from the password-change rekey, or make a colleague's DEK look
/// like an own key the KEK cannot open (unlock refused).
String verifiedOwnerId(PullObject obj) =>
    obj.objectType == 'dek' ? obj.signatureUserId : obj.ownerId;

/// The formula of a checkpoint's state_hash ('state_v'; R11 part 3: the only one).
const stateHashVersion = 3;

/// Spec 8.3 state_hash over raw sync objects ({id, version, payload,
/// parent_ref, is_deleted, object_type, target_user_id}): the core's formula
/// (core/src/formats.rs state_hash, docs/CORE_UNIFICATION.md U6g). R17-N1
/// and R11 part 5.6: every signed field counts.
String computeStateHash(
  Iterable<Map<String, dynamic>> objects,
  CryptoService crypto,
) {
  bool deleted(Object? d) => d == true || (d is int && d != 0);
  return syncCore('state_hash', {
        'objects': [
          for (final object in objects)
            {
              'id': object['id'] as String,
              'version': object['version'] as int,
              // web-p7 review 3 B2: a queued change counts as the copy it
              // builds on (confirmedStateObject), whose hash goes as is.
              'payload_hash':
                  object['state_payload_hash'] as String? ??
                  crypto.sha256Hex(object['payload'] as Uint8List),
              'parent_ref': object['parent_ref'],
              'is_deleted': deleted(object['is_deleted']),
              'object_type': object['object_type'] as String,
              'target_user_id': object['target_user_id'],
            },
        ],
      })
      as String;
}

/// web-p7 review 3 B2: the state hash fields of a vault_objects row as the
/// server confirmed it. A queued change of a row the server confirmed (it
/// keeps its commit_seq) counts as the copy it builds on: its base version
/// and hash (the hash as is), in the folder and with the delete mark of the
/// copy it was made on ([from], [madeFrom]; not known: the row's own folder,
/// live). Counted with its new payload, the state at an unchanged seq changed
/// here, not on the server: a pull at the same seq after an edit (after a
/// push the server refused, the forged move of P7 pulled before the edit)
/// said STATE MISMATCH on every Sync, and the conflict dialog was never
/// reached.
Map<String, dynamic> confirmedStateObject(
  Map<String, Object?> row, [
  Map<String, Object?>? from,
]) {
  final base = row['base_version'];
  final hash = row['base_hash'];
  if (row['queued'] != 1 ||
      row['commit_seq'] == null ||
      base is! int ||
      hash is! String) {
    return stateObject(row);
  }
  return {
    'id': row['id'] as String,
    'version': base,
    'state_payload_hash': hash,
    'parent_ref': (from ?? row)['parent_ref'],
    'is_deleted': from?['is_deleted'] ?? 0,
    'object_type': row['object_type'],
    'target_user_id': row['target_user_id'],
  };
}

/// [confirmedStateObject] of [row] with the copy it was made on.
Future<Map<String, dynamic>> countedState(
  DatabaseExecutor db,
  Map<String, Object?> row,
) async => confirmedStateObject(
  row,
  row['queued'] == 1 ? await madeFrom(db, row) : null,
);

/// The state hash fields of a vault_objects row or a server copy.
Map<String, dynamic> stateObject(Map<String, Object?> row) => {
  'id': row['id'] as String,
  'version': row['version'] as int,
  'payload': Uint8List.fromList(row['payload'] as List<int>),
  'parent_ref': row['parent_ref'],
  'is_deleted': row['is_deleted'],
  'object_type': row['object_type'],
  'target_user_id': row['target_user_id'],
};

class SyncService {
  static final SyncService _instance = SyncService._();
  factory SyncService() => _instance;
  SyncService._() {
    // web-p7 review 7 B1: 'Use the server's version' of a change below a
    // refused copy writes it to an export file before it drops it.
    _vault.exportBeforeDrop = (rows) async =>
        (await _exportDirtyObjects(rows: rows))?.path;
  }

  /// SharedPreferences key of the account name this phone signs in with.
  static const usernamePrefKey = 'sezam_username';

  /// The unsigned account name a 409 'Identity key rotated' carried (review
  /// c02cc47 R17-L): the takeover tries it and keeps it only once
  /// /auth/recover under it opens this account.
  static const rotatedUsernamePrefKey = 'sezam_rotated_username';

  final _crypto = CryptoService();
  final _db = DatabaseService();
  final _vault = VaultService();
  final http.Client _http = TimeoutClient(http.Client());

  String? _serverUrl;
  String? _token;

  /// INV-8: whether a typed password opens the unlocked vault (the account
  /// password check of [forgetTeamLogPin]). Replaced only by unit tests whose
  /// vault was opened with a bare KEK.
  Future<bool> Function(String password) passwordOpensVault = (password) =>
      AuthService().passwordOpensUnlockedVault(password);

  // Review d615826: the app syncs after unlock, on pull-to-refresh and after
  // changes; overlapping syncs ran their pushes and pulls interleaved on one
  // checkpoint. Sync, push, pull, full resync and the local re-key now run
  // one at a time; a call made while holding the lock (sync -> push) runs at
  // once.
  Future<void> _lockTail = Future.value();
  static final _lockHeld = Object();

  Future<T> _exclusive<T>(Future<T> Function() op) {
    if (identical(Zone.current[_lockHeld], this)) return op();
    final previous = _lockTail;
    final released = Completer<void>();
    _lockTail = released.future;
    return previous
        .then((_) => runZoned(op, zoneValues: {_lockHeld: this}))
        .whenComplete(released.complete);
  }

  /// A new app process has no sync running. Only for tests that simulate a
  /// killed app inside one process: the killed sync must not hold the lock.
  void forgetRunningSyncsForTesting() => _lockTail = Future.value();

  bool get isConfigured => _serverUrl != null && _serverUrl!.isNotEmpty;
  bool get isAuthenticated => _token != null;
  String? get serverUrl => _serverUrl;
  String? get token => _token;

  /// Configure the server URL.
  void configure(String serverUrl) {
    _serverUrl = serverUrl.endsWith('/')
        ? serverUrl.substring(0, serverUrl.length - 1)
        : serverUrl;
  }

  /// The signing keys the team log [log] names for member [userId], the
  /// current one first; empty when it names no such member. Each key record
  /// links a key to the one before it. Only for a log this phone trusts.
  static List<Uint8List> logMemberSigningKeys(LocalTeamLog log, String userId) {
    final member = log.team.members[userId];
    if (member == null || member.signingPk.isEmpty) return const [];
    final named = <String>[member.signingPk];
    for (final record in log.records.reversed) {
      final body = jsonDecode(record['body'] as String) as Map;
      final data = body['data'];
      if ((body['type'] == 'member.add' || body['type'] == 'member.keys') &&
          data is Map &&
          data['user_id'] == userId &&
          data['signing_pk'] is String &&
          !named.contains(data['signing_pk'])) {
        named.add(data['signing_pk'] as String);
      }
    }
    return [for (final pk in named) hexToBytes(pk)];
  }

  static Future<List<Uint8List>> resolveAuthorSigningKeys({
    required String ownerId,
    required String currentUserId,
    required Uint8List currentUserSigningPk,
    required Future<Map<String, dynamic>?> Function(String userId) loadKnownKey,
    required Future<Map<String, dynamic>> Function(String userId)
    fetchPublicKeys,
    required Future<void> Function(Map<String, dynamic> key) saveKnownKey,
  }) async {
    final Map<String, dynamic>? existing;
    final Map<String, dynamic> remote;
    try {
      existing = ownerId == currentUserId ? null : await loadKnownKey(ownerId);
      remote = await fetchPublicKeys(ownerId);
    } catch (e) {
      throw SyncIntegrityException(
        'REJECT owner $ownerId — public keys unavailable: $e',
      );
    }

    late Uint8List signingPk;
    late Uint8List encryptionPk;
    final archivedSigningKeys = <Uint8List>[];
    try {
      final signingHex = remote['signing_pk'];
      final encryptionHex = remote['encryption_pk'];
      if (signingHex is! String || encryptionHex is! String) {
        throw const FormatException('missing public key');
      }
      signingPk = hexToBytes(signingHex);
      encryptionPk = hexToBytes(encryptionHex);
      if (signingPk.length != 32 || encryptionPk.length != 32) {
        throw const FormatException('public keys must be 32 bytes');
      }

      // Trust an archived key only through a rotation certificate signed by
      // its successor (core/src/keyring.rs). The current key is the root;
      // callers below reject the response if it is not trusted.
      archivedSigningKeys.addAll([
        for (final (archived, _) in keyRing(
          ownerId,
          signingPk,
          encryptionPk,
          remote['archived_keys'],
        ).skip(1))
          archived,
      ]);
    } catch (e) {
      throw SyncIntegrityException(
        'REJECT owner $ownerId — malformed public keys: $e',
      );
    }

    if (ownerId == currentUserId) {
      if (!_sameBytes(signingPk, currentUserSigningPk)) {
        throw SyncIntegrityException(
          'REJECT owner $ownerId — server current key differs from local identity',
        );
      }
      return [currentUserSigningPk, ...archivedSigningKeys];
    }

    final fingerprint = CryptoService().computeFingerprint(
      signingPk,
      encryptionPk,
    );
    if (existing != null) {
      final cachedSigningPk = Uint8List.fromList(
        existing['signing_pk'] as List<int>,
      );
      final cachedEncryptionPk = Uint8List.fromList(
        existing['encryption_pk'] as List<int>,
      );
      final cachedFingerprint = existing['fingerprint'] as String;
      final cachedFingerprintValid =
          CryptoService().computeFingerprint(
            cachedSigningPk,
            cachedEncryptionPk,
          ) ==
          cachedFingerprint;
      if (!cachedFingerprintValid ||
          !_sameBytes(cachedSigningPk, signingPk) ||
          !_sameBytes(cachedEncryptionPk, encryptionPk)) {
        throw TofuKeyChangeException(
          userId: ownerId,
          oldFingerprint: cachedFingerprint,
          newFingerprint: fingerprint,
          signingPk: signingPk,
          encryptionPk: encryptionPk,
        );
      }
      return [cachedSigningPk, ...archivedSigningKeys];
    }

    final now = DateTime.now().millisecondsSinceEpoch;
    await saveKnownKey({
      'user_id': ownerId,
      'signing_pk': signingPk,
      'encryption_pk': encryptionPk,
      'fingerprint': fingerprint,
      'first_seen': now,
      'last_verified': now,
    });
    return [signingPk, ...archivedSigningKeys];
  }

  /// Re-pins a changed peer key, but only the exact key the user saw in the
  /// warning, verified out of band, and only if the old pin is still the one
  /// the warning was about. Mirrors desktop SyncClient.confirm_tofu_key_change.
  static Future<void> confirmTofuKeyChange(
    TofuKeyChangeException change,
    String verifiedFingerprint, {
    required Future<Map<String, dynamic>?> Function(String userId) loadKnownKey,
    required Future<void> Function(Map<String, dynamic> key) saveKnownKey,
  }) async {
    final detected = CryptoService().computeFingerprint(
      change.signingPk,
      change.encryptionPk,
    );
    if (verifiedFingerprint != change.newFingerprint ||
        change.newFingerprint != detected) {
      throw ArgumentError(
        'Verified fingerprint does not match the detected key change',
      );
    }
    final existing = await loadKnownKey(change.userId);
    if (existing == null || existing['fingerprint'] != change.oldFingerprint) {
      throw StateError('Pinned key changed while confirmation was pending');
    }
    await saveKnownKey({
      ...existing,
      'signing_pk': change.signingPk,
      'encryption_pk': change.encryptionPk,
      'fingerprint': change.newFingerprint,
      'last_verified': DateTime.now().millisecondsSinceEpoch,
    });
  }

  Future<void> acceptTofuKeyChange(
    TofuKeyChangeException change,
    String verifiedFingerprint,
  ) => confirmTofuKeyChange(
    change,
    verifiedFingerprint,
    loadKnownKey: _db.getKnownKey,
    saveKnownKey: _db.upsertKnownKey,
  );

  /// Goal #443: whether [signingPk] of a signer whose key ring is [ring]
  /// (current key first, as resolveAuthorSigningKeys returns it) may vouch
  /// for the object [entryKey] names (keyVoucherKey). The current key always
  /// may; a retired one only for what a list of the current key names
  /// ([vouched]), never for whatever the server dates before its rotation.
  static bool keyMayVouch(
    Uint8List signingPk,
    List<Uint8List> ring,
    Set<String> Function() vouched,
    String entryKey,
  ) {
    if (ring.isNotEmpty && _sameBytes(ring.first, signingPk)) return true;
    return vouched().contains(entryKey);
  }

  /// The successor key's certificate over an archived key: the core's
  /// message (docs/CORE_UNIFICATION.md U6c).
  static Uint8List keyRotationMessage(
    String userId,
    Uint8List oldSigningPk,
    Uint8List oldEncryptionPk,
    Uint8List newSigningPk,
    Uint8List newEncryptionPk,
  ) => hexToBytes(
    syncCore('key_rotation_message', {
          'user_id': userId,
          'old_signing_pk': bytesToHex(oldSigningPk),
          'old_encryption_pk': bytesToHex(oldEncryptionPk),
          'new_signing_pk': bytesToHex(newSigningPk),
          'new_encryption_pk': bytesToHex(newEncryptionPk),
        })
        as String,
  );

  static bool _sameBytes(Uint8List left, Uint8List right) {
    if (left.length != right.length) return false;
    var difference = 0;
    for (var i = 0; i < left.length; i++) {
      difference |= left[i] ^ right[i];
    }
    return difference == 0;
  }

  /// keyVoucherKey of every version this phone holds as the server copy (it
  /// verified them): a row only when nothing is queued for it. A version this
  /// phone made and has not sent is no server copy (R16-Z, desktop:
  /// _held_entries): a voucher of an unsent tombstone let a retired key sign
  /// that version live.
  ///
  /// R17-N1: an entry names the whole signed message and its signer, under
  /// each key of the signer's ring ([ringOf]); a queued row's base is left
  /// out, the phone does not keep that copy's other signed fields.
  static Set<String> heldVoucherKeys(
    List<Map<String, dynamic>> rows,
    List<Uint8List> Function(String signerId) ringOf,
  ) => {
    for (final row in rows)
      if (row['queued'] != 1 &&
          row['payload_hash'] is String &&
          row['version'] is int &&
          _signerOf(row) != null)
        for (final key in ringOf(_signerOf(row)!))
          if (keyVoucherObjectEntry(
                id: row['id'] as String,
                objectType: '${row['object_type']}',
                parentRef: row['parent_ref'] as String?,
                targetUserId: row['target_user_id'] as String?,
                isDeleted: (row['is_deleted'] as int?) ?? 0,
                version: row['version'] as int,
                payloadHash: row['payload_hash'] as String,
                signerId: _signerOf(row)!,
                signingPk: key,
              )
              case final entry?)
            keyVoucherKey(entry.$1, entry.$2, entry.$3),
  };

  /// The account whose signature a held row carried (write_authority.dart).
  static String? _signerOf(Map<String, dynamic> row) =>
      (row['signer_id'] ?? row['owner_id']) as String?;

  /// The voucher lists of [userId]'s current key (goal #443); a server from
  /// before them has none, which vouches for nothing.
  /// R17-N10: the server pages them; `next` is '' after the last page (at
  /// most [keyVoucherMaxPages], src/sezam/key_vouchers.py MAX_PAGES).
  @visibleForTesting
  Future<Object?> fetchKeyVoucherLists(String userId) async {
    final lists = <Object?>[];
    var after = '';
    for (var page = 0; page < keyVoucherMaxPages; page++) {
      final query = after.isEmpty ? '' : '?after=${Uri.encodeComponent(after)}';
      final response = await _http.get(
        Uri.parse(
          '$_serverUrl/api/users/${Uri.encodeComponent(userId)}/key-vouchers$query',
        ),
        headers: _authHeaders(),
      );
      if (response.statusCode == 404) return const [];
      _checkResponse(response, 'fetchKeyVouchers');
      final body = jsonDecode(response.body) as Map<String, dynamic>;
      final served = body['lists'];
      if (served is! List) return served;
      lists.addAll(served);
      after = body['next'] is String ? body['next'] as String : '';
      if (after.isEmpty) break;
    }
    return lists;
  }

  static const keyVoucherMaxPages = 64;

  /// Review 13 of 06c2adf (4): this account's signing keys, the current one
  /// first, then each earlier one the rotation chain in the server's archive
  /// vouches for (core/src/keyring.rs). Empty when the server cannot be
  /// reached (an offline import still has the team log's keys); a server
  /// whose current key is not this phone's is refused (TOFU), as on pull.
  Future<List<Uint8List>> ownSigningKeyRing() async {
    final userId = _vault.userId;
    final signingPk = _vault.signingPublicKey;
    if (!isConfigured ||
        !isAuthenticated ||
        userId == null ||
        signingPk == null) {
      return const [];
    }
    var unavailable = false;
    try {
      return await resolveAuthorSigningKeys(
        ownerId: userId,
        currentUserId: userId,
        currentUserSigningPk: signingPk,
        loadKnownKey: _db.getKnownKey,
        fetchPublicKeys: (id) async {
          try {
            return await _fetchPublicKeys(id);
          } catch (_) {
            unavailable = true;
            rethrow;
          }
        },
        saveKnownKey: _db.upsertKnownKey,
      );
    } on SyncIntegrityException {
      if (unavailable) return const [];
      rethrow;
    }
  }

  Future<Map<String, dynamic>> _fetchPublicKeys(String userId) async {
    final response = await _http.get(
      Uri.parse('$_serverUrl/api/users/${Uri.encodeComponent(userId)}/keys'),
      headers: _authHeaders(),
    );
    _checkResponse(response, 'fetchPublicKeys');
    return jsonDecode(response.body) as Map<String, dynamic>;
  }

  // ── Authentication ──

  /// Fetch server metadata (argon2 params, per-user salts).
  /// No auth required — public endpoint.
  Future<Map<String, dynamic>> fetchMeta({String? username}) async {
    _ensureConfigured();

    var url = '$_serverUrl/api/meta';
    if (username != null) {
      url += '?username=${Uri.encodeComponent(username)}';
    }

    final response = await _http.get(Uri.parse(url), headers: _headers());
    _checkResponse(response, 'fetchMeta');

    return jsonDecode(response.body) as Map<String, dynamic>;
  }

  /// Challenge-response authentication.
  ///
  /// 1. POST /api/auth/challenge -> get challenge
  /// 2. Sign challenge with Ed25519
  /// 3. POST /api/auth/verify -> get JWT
  ///
  /// Returns {token, user_id, is_admin}.
  Future<Map<String, dynamic>> authenticate({
    required String username,
    required Uint8List signingSecretKey,
  }) async {
    _ensureConfigured();

    // Step 1: Get challenge
    final challengeResp = await _http.post(
      Uri.parse('$_serverUrl/api/auth/challenge'),
      headers: _headers(),
      body: jsonEncode({'username': username}),
    );
    _checkResponse(challengeResp, 'challenge');
    final challengeData =
        jsonDecode(challengeResp.body) as Map<String, dynamic>;
    final challengeHex = challengeData['challenge'] as String;
    final challengeBytes = hexToBytes(challengeHex);

    // Step 2: Sign challenge with Ed25519
    final signature = _crypto.signAuthChallenge(
      challengeBytes,
      signingSecretKey,
    );

    // Step 3: Verify with server
    final verifyResp = await _http.post(
      Uri.parse('$_serverUrl/api/auth/verify'),
      headers: _headers(),
      body: jsonEncode({
        'username': username,
        'challenge': challengeHex,
        'signature': bytesToHex(signature),
      }),
    );
    // Another device rotated the identity key: the new keypair is taken
    // over with the password, like a password change made elsewhere.
    if (verifyResp.statusCode == 409 &&
        verifyResp.body.contains('Identity key rotated')) {
      // Review 526419e N8: a renamed account is taken over under its current
      // name, not the old one another account holds now. R17-L: the name
      // is unsigned, only a candidate the takeover tries.
      final currentName = _rotatedAccountName(verifyResp.body);
      if (currentName != null && currentName != username) {
        final prefs = await SharedPreferences.getInstance();
        await prefs.setString(rotatedUsernamePrefKey, currentName);
      }
      throw const KeyEpochStaleException();
    }
    if (verifyResp.statusCode == 401 &&
        namedByTeamLog(Uint8List.sublistView(signingSecretKey, 32, 64))) {
      throw const AccountLostOnServerException();
    }
    _checkResponse(verifyResp, 'verify');
    final authData = jsonDecode(verifyResp.body) as Map<String, dynamic>;

    _token = authData['token'] as String;

    // Review e4cd15a (low): the server's name migration may have moved this
    // account off the name it signed in with; the answer carries the current
    // one, which every later login of this phone uses. The name is unsigned
    // (INV-3, review e443cbc #428): it is kept only once this phone's key
    // logs in under it, so a lie cannot lock the phone out.
    final rawName = authData['username'];
    final currentName = rawName is String && rawName.isNotEmpty
        ? rawName
        : null;
    _signedInAs = username;
    _accountName =
        currentName != null &&
            (currentName == username ||
                await _logsInAs(currentName, signingSecretKey))
        ? currentName
        : null;
    if (_accountName != null && _accountName != username) {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString(usernamePrefKey, _accountName!);
    }

    return authData;
  }

  /// Whether the team log this phone holds names its account as a current
  /// member with [signingPk] (this phone's key by default).
  bool namedByTeamLog([Uint8List? signingPk]) {
    final userId = _vault.userId;
    final key = signingPk ?? _vault.signingPublicKey;
    final member = userId == null ? null : _vault.teamLog?.team.members[userId];
    return member != null &&
        member.active &&
        key != null &&
        member.signingPk == bytesToHex(key);
  }

  /// Review 8595ec1 #1: bring this member account back, under the id the
  /// team log names, on a server restored from a backup older than it
  /// (POST /api/auth/rejoin, a proof by the keys the log holds). Leaves an
  /// onboarding session for the key material upload. Returns false when the
  /// server has the account already (409).
  Future<bool> rejoin({required String username, required int keyEpoch}) async {
    _ensureConfigured();
    final userId = _vault.userId;
    final signingSk = _vault.signingSecretKey;
    final signingPk = _vault.signingPublicKey;
    final encryptionPk = _vault.encryptionPublicKey;
    if (userId == null ||
        signingSk == null ||
        signingPk == null ||
        encryptionPk == null) {
      throw StateError('Unlock the vault first');
    }
    final challengeResp = await _http.post(
      Uri.parse('$_serverUrl/api/auth/challenge'),
      headers: _headers(),
      body: jsonEncode({'username': username}),
    );
    _checkResponse(challengeResp, 'rejoin challenge');
    final challengeHex =
        (jsonDecode(challengeResp.body) as Map<String, dynamic>)['challenge']
            as String;
    final message = rejoinMessage(
      hexToBytes(challengeHex),
      userId,
      username,
      signingPk,
      encryptionPk,
      keyEpoch,
    );
    final response = await _http.post(
      Uri.parse('$_serverUrl/api/auth/rejoin'),
      headers: _headers(),
      body: jsonEncode({
        'username': username,
        'user_id': userId,
        'signing_pk': bytesToHex(signingPk),
        'encryption_pk': bytesToHex(encryptionPk),
        'key_epoch': keyEpoch,
        'challenge': challengeHex,
        'signature': bytesToHex(_crypto.signChallenge(message, signingSk)),
      }),
    );
    if (response.statusCode == 409 &&
        _errorCode(response) == 'username_taken') {
      throw UsernameTakenException(username);
    }
    if (response.statusCode == 409) return false;
    _checkResponse(response, 'rejoin');
    _token =
        (jsonDecode(response.body) as Map<String, dynamic>)['token'] as String;
    return true;
  }

  Future<Map<String, dynamic>> resumeRegistration({
    required String username,
    required Uint8List signingSecretKey,
  }) async {
    _ensureConfigured();
    final challenge = await _http.post(
      Uri.parse('$_serverUrl/api/auth/challenge'),
      headers: _headers(),
      body: jsonEncode({'username': username}),
    );
    _checkResponse(challenge, 'registration challenge');
    final challengeHex =
        (jsonDecode(challenge.body) as Map)['challenge'] as String;
    final response = await _http.post(
      Uri.parse('$_serverUrl/api/auth/registration-resume'),
      headers: _headers(),
      body: jsonEncode({
        'username': username,
        'challenge': challengeHex,
        'signature': bytesToHex(
          _crypto.signAuthChallenge(hexToBytes(challengeHex), signingSecretKey),
        ),
      }),
    );
    _checkResponse(response, 'registration resume');
    final result = jsonDecode(response.body) as Map<String, dynamic>;
    _token = result['token'] as String;
    return result;
  }

  String? _signedInAs;
  String? _accountName;

  /// Whether the server lets [signingSecretKey] log in under [name]; the
  /// session of that login replaces the current one.
  Future<bool> _logsInAs(String name, Uint8List signingSecretKey) async {
    try {
      final challengeResp = await _http.post(
        Uri.parse('$_serverUrl/api/auth/challenge'),
        headers: _headers(),
        body: jsonEncode({'username': name}),
      );
      if (challengeResp.statusCode != 200) {
        return false;
      }
      final challengeHex =
          (jsonDecode(challengeResp.body) as Map<String, dynamic>)['challenge']
              as String;
      final signature = _crypto.signAuthChallenge(
        hexToBytes(challengeHex),
        signingSecretKey,
      );
      final verifyResp = await _http.post(
        Uri.parse('$_serverUrl/api/auth/verify'),
        headers: _headers(),
        body: jsonEncode({
          'username': name,
          'challenge': challengeHex,
          'signature': bytesToHex(signature),
        }),
      );
      if (verifyResp.statusCode != 200) {
        return false;
      }
      final token =
          (jsonDecode(verifyResp.body) as Map<String, dynamic>)['token'];
      if (token is! String || token.isEmpty) {
        return false;
      }
      _token = token;
      return true;
    } catch (_) {
      return false;
    }
  }

  static String? _rotatedAccountName(String body) {
    try {
      final decoded = jsonDecode(body);
      final detail = decoded is Map ? decoded['detail'] : null;
      final name = detail is Map ? detail['username'] : null;
      return name is String && name.isNotEmpty ? name : null;
    } on FormatException {
      return null;
    }
  }

  /// The name to store for a login typed as [username]: the server's current
  /// name of the account when this service just signed in under [username].
  String accountNameFor(String username) =>
      username == _signedInAs && _accountName != null
      ? _accountName!
      : username;

  /// Recover encrypted keypair from server using auth_proof (Path B).
  ///
  /// POST /api/auth/recover {username, auth_proof} -> {encrypted_keypair, argon2_salt}
  Future<Map<String, dynamic>> recover({
    required String username,
    required Uint8List authProof,
    Map<String, int>? argon2Params,
  }) async {
    _ensureConfigured();

    final response = await _http.post(
      Uri.parse('$_serverUrl/api/auth/recover'),
      headers: _headers(),
      body: jsonEncode({
        'username': username,
        'auth_proof': bytesToHex(authProof),
        // An account stored without params adopts the ones this proof was
        // derived with (lockout review N2).
        if (argon2Params != null) 'argon2_params': argon2Params,
      }),
    );
    _checkResponse(response, 'recover');

    return jsonDecode(response.body) as Map<String, dynamic>;
  }

  /// Provision a new device using a one-time token (from QR code).
  ///
  /// POST /api/auth/provision {token, username} -> {encrypted_keypair, argon2_salt}
  Future<Map<String, dynamic>> provision({
    required String token,
    required String username,
  }) async {
    _ensureConfigured();

    final response = await _http.post(
      Uri.parse('$_serverUrl/api/auth/provision'),
      headers: _headers(),
      body: jsonEncode({'token': token, 'username': username}),
    );
    _checkResponse(response, 'provision');

    return jsonDecode(response.body) as Map<String, dynamic>;
  }

  /// Logout — revoke JWT.
  Future<void> logout() async {
    if (_token == null || _serverUrl == null) return;

    try {
      await _http.post(
        Uri.parse('$_serverUrl/api/auth/logout'),
        headers: _authHeaders(),
        body: jsonEncode({'token': _token}),
      );
    } catch (_) {
      // Ignore logout errors (network offline, etc.)
    }

    _token = null;
  }

  // ── Delta Push ──

  /// Sends what waits here, in at most three rounds, each closed by a pull:
  /// only a pull ends an unsent change or moves what it builds on, and what
  /// can go after it goes at once. [PushResult] names what stays and why, and
  /// passes on what the pulls brought or have to tell.
  ///
  /// POST /api/sync {objects: [...], atomic_batch: false}
  Future<PushResult> push() => _exclusive(_push);

  Future<PushResult> _push() async {
    _ensureAuthenticated();
    final before = _untold;
    PullResult? pulledNow() => identical(_untold, before) ? null : _told();
    if (await _db.getSetting(serverRollbackSetting) != null) {
      // R11-P0-4 (review 11 of de4a8891): a phone that saw the server go back
      // pushed on as if nothing happened. The pull first: one that matches
      // this phone's checkpoint clears the flag, else it throws.
      _toTell(await _pull(fullResync: false));
    }
    if (await _vault.rootIsUnsent()) {
      // R13 phone-check: another device may have made the account's root.
      _toTell(await _pull(fullResync: false));
      await _vault.reloadData();
      await _vault.settleRoot();
    }
    // INV-7: a log refused at unlock holds back the team's rows only, each
    // reported with the refusal (its cause and way out); the personal tree's go.
    if (_vault.userId != null && _vault.teamLogRefusal == null) {
      requireConfirmedGenesis(
        await readConfirmedTeamGenesis(_vault.userId!),
        _vault.teamLog?.team.genesisHash,
      );
    }
    if ((await _db.getDirtyObjects()).isEmpty) {
      return PushResult(
        accepted: 0,
        conflicts: 0,
        errors: const [],
        pulled: pulledNow(),
      );
    }
    // The log first: it names the keys. While it, or the pull that follows it,
    // does not come, only the team's rows wait for it (INV-7).
    Object? behind;
    try {
      if (await _teamLogMovedOn()) {
        _toTell(await _pull(fullResync: false));
        await _vault.reloadData();
      }
    } catch (e) {
      behind = e;
    }
    var accepted = 0;
    var said = const <String, String>{};
    final tried = <String>{};
    Object? notConfirmed;
    for (var round = 1; round <= 3; round++) {
      final sent = await _pushRound(behind);
      accepted += sent.accepted;
      said = sent.said;
      if (sent.tried.isEmpty) break; // nothing was sent and nothing waits
      tried.addAll(sent.tried);
      final PullResult pulled;
      try {
        pulled = await _pull(fullResync: false);
        _toTell(pulled);
        await _vault.reloadData();
      } catch (e) {
        // What the server took it has; the next pull tells this phone.
        notConfirmed = e;
        break;
      }
      behind = null;
      final open = await _openQuestions();
      if (!(await _db.getDirtyObjects()).any(
        (row) =>
            !open.contains(row['id']) &&
            (!tried.contains(_form(row)) ||
                (pulled.newObjects > 0 && said.containsKey(row['id']))),
      )) {
        break;
      }
    }
    final open = await _openQuestions();
    final errors = [
      for (final row in await _db.getDirtyObjects())
        if (open.contains(row['id']))
          "${row['id']}: changed on another device too; choose 'Keep my "
              "changes' or 'Use server versions'"
        else if (said[row['id']] case final why?)
          "${row['id']}: $why",
      // The answer is unsigned: refused under a name this phone does not hold.
      for (final MapEntry(key: id, value: why) in said.entries)
        if (await _db.getObject(id) == null) '$id: $why',
    ];
    return PushResult(
      accepted: accepted,
      conflicts: errors.length,
      errors: errors,
      pulled: notConfirmed == null ? pulledNow() : null,
      notConfirmed: notConfirmed,
    );
  }

  /// Whether the server's team log is not the one this phone follows.
  Future<bool> _teamLogMovedOn() async {
    final team = _vault.teamLog?.team;
    if (team == null) return false;
    final response = await _http.get(
      Uri.parse('$_serverUrl/api/team-log?since=${team.headSeq}'),
      headers: _authHeaders(),
    );
    _checkResponse(response, 'team log');
    final head = (jsonDecode(response.body) as Map<String, dynamic>)['head'];
    return head is! Map ||
        head['seq'] != team.headSeq ||
        head['hash'] != team.headHash;
  }

  /// The changes with an open question: a server copy held aside.
  Future<Set<Object?>> _openQuestions() async => {
    for (final c in await _db.getSyncConflictShadows()) c['object_id'],
  };

  /// A queued row as it goes out: another one was not tried yet.
  static String _form(Map<String, dynamic> row) => jsonEncode([
    for (final column in const [
      'id',
      'version',
      'payload_hash',
      'parent_ref',
      'is_deleted',
      'base_version',
      'base_hash',
    ])
      row[column],
  ]);

  /// One round of [_push]: what may go goes. [said]: why each row that stays
  /// does; [tried]: every row it looked at.
  Future<({int accepted, Map<String, String> said, Set<String> tried})>
  _pushRound(Object? behind) async {
    final (going: going, stays: said) = await _vault.rowsToSend(
      refusal: behind,
    );
    final tried = {
      for (final row in await _db.getDirtyObjects())
        if (said.containsKey(row['id'])) _form(row),
      for (final (_, form) in going) _form(form),
    };

    final keyEpoch =
        int.tryParse(await _db.getSetting('key_epoch') ?? '0') ?? 0;
    // Review 7c10379: what this phone sends may build on a commit a restored
    // server lost (as desktop SM7); the server refuses it with
    // history_changed and the full resync keeps and resends what was lost.
    final checkpoint = _vault.userId == null
        ? null
        : await _loadSyncCheckpoint();
    final checkSeq = checkpoint == null ? 0 : _commitTokenSeq(checkpoint);
    final checkToken = checkSeq > 0
        ? checkpoint!['commit_token'] as String?
        : null;
    var acceptedCount = 0;
    final rows = {for (final row in going) row.$2['id'] as String: row};
    // Review 526419e #1: at most 1000 objects / 16 MiB per request.
    for (final part in splitForPush([
      for (final (_, form) in going) _onTheWire(form),
    ])) {
      final ready = await _vault.readyToSend([
        for (final obj in part) rows[obj['id']]!,
      ]);
      final chunk = [
        for (final obj in part)
          if (ready.contains(obj['id'])) obj,
      ];
      if (chunk.isEmpty) continue; // typed on meanwhile: the next round
      final response = await _http.post(
        Uri.parse('$_serverUrl/api/sync'),
        headers: _authHeaders(),
        body: jsonEncode({
          'objects': chunk,
          'atomic_batch': false,
          'key_epoch': keyEpoch,
          if (checkToken != null) ...{
            'check_seq': checkSeq,
            'check_token': checkToken,
          },
        }),
      );
      if (response.statusCode == 409 && response.body.contains('key epoch')) {
        throw const KeyEpochStaleException();
      }
      if (response.statusCode == 409 &&
          _errorCode(response) == 'history_changed') {
        // Review 12 of d70aba5: this one unsigned answer set the flag, which
        // spares the pull's gate its second question. The pull decides now
        // (R11-P0-4): a server that went back sets it and throws there.
        _toTell(await _pull(fullResync: false));
        throw const SyncException(
          operation: 'push',
          statusCode: 409,
          message:
              'The server refused the push as built on a commit it no longer '
              'holds, but its pull still shows that commit; nothing was sent. '
              'Sync again.',
        );
      }
      _checkResponse(response, 'push');

      final data = jsonDecode(response.body) as Map<String, dynamic>;
      final accepted = data['accepted'] as List? ?? [];
      final sent = {for (final obj in chunk) obj['id'] as String: obj};
      final db = await _db.database;
      final conflicts = [
        // R13 b3: another device wrote what this phone only sealed again: no
        // change of the user's was refused, and the pull brings that copy.
        for (final c in data['conflicts'] as List? ?? [])
          if (!(c['server_version'] is int &&
              sent[c['id']] != null &&
              (c['server_version'] as int) >=
                  (sent[c['id']]!['version'] as int) &&
              await isKeyOnly(db, sent[c['id']]!)))
            c,
      ];
      final needed = await _vault.keysOfUnsent();
      for (final acc in accepted) {
        final id = acc['id'];
        if (sent[id] == null || needed.contains(id)) continue;
        await _db.endAccepted(sent[id]!, acc['commit_seq'] as int?);
      }
      // web-p7 review 2 B1: a conflict below a folder the pulls refused is
      // one the user resolves (getSyncConflicts names it).
      await noteConflictsBelowRefused(db, [
        for (final c in conflicts)
          if (c is Map) Map<String, dynamic>.from(c),
      ]);
      acceptedCount += accepted.length;
      for (final c in conflicts) {
        said[c['id'] as String] = c['code'] == teamLogRequiredCode
            ? teamLogRequiredAdvice
            : '${c['error'] ?? 'conflict'}';
      }
      // R13 small-ends 2: an item deleted on another device whose tombstone
      // the server collected. No pull brings a copy to choose from, and the
      // change was refused on every sync. It goes on the collected copy (the
      // next round), as on the desktop: an edit brings the item back, and the
      // user can delete it. A conflict the app shows is left to the user.
      final open = {
        for (final c in await _db.getSyncConflicts()) c['object_id'],
      };
      for (final c in conflicts) {
        final version = c['server_version'];
        final hash = c['server_payload_hash'];
        if (c['code'] != collectedObjectCode ||
            sent[c['id']] == null ||
            open.contains(c['id']) ||
            // Unsigned: a base the server never takes (422 for the whole
            // push) would hold back everything this phone has to send.
            version is! int ||
            version < 0 ||
            version >= 0x7fffffff ||
            hash is! String ||
            !RegExp(r'^[0-9a-f]{64}$').hasMatch(hash)) {
          continue;
        }
        await _vault.keepOverCollected(c['id'] as String, (
          version: version,
          hash: hash,
        ));
      }
    }
    return (accepted: acceptedCount, said: said, tried: tried);
  }

  /// [row] as POST /api/sync takes it.
  static Map<String, dynamic> _onTheWire(Map<String, dynamic> row) => {
    'id': row['id'],
    'object_type': row['object_type'],
    'payload': base64Encode(row['payload'] as Uint8List),
    'parent_ref': row['parent_ref'],
    'target_user_id': row['target_user_id'],
    'version': row['version'],
    'is_deleted': row['is_deleted'] ?? 0,
    'payload_hash': row['payload_hash'] ?? '',
    'signature': row['client_signature'] != null
        ? bytesToHex(row['client_signature'] as Uint8List)
        : '',
    'write_policy': row['write_policy'] as String? ?? 'owner_only',
    // S1: the server copy this change builds on; none for a new object.
    if (row['base_version'] != null) ...{
      'base_version': row['base_version'],
      'base_payload_hash': row['base_hash'],
    },
  };

  // ── Delta Pull ──

  String _checkpointKey([String? userId]) {
    userId ??= _vault.userId;
    if (userId == null || userId.isEmpty) {
      throw StateError('Vault user identity is required for sync checkpoints');
    }
    return 'sync_checkpoint:$userId';
  }

  Uint8List _checkpointAAD([String? userId]) => Uint8List.fromList(
    utf8.encode('sezam-sync-checkpoint-v1:${userId ?? _vault.userId}'),
  );

  Future<Map<String, dynamic>?> _loadSyncCheckpoint({
    Uint8List? kek,
    String? userId,
  }) async {
    final raw = await _db.getSyncState(_checkpointKey(userId));
    if (raw == null) return null;
    if (!raw.startsWith('enc:v1:')) {
      throw const SyncIntegrityException(
        'Refusing plaintext or malformed sync checkpoint',
      );
    }

    kek ??= _vault.currentKek;
    if (kek == null) throw StateError('Vault must be unlocked');
    try {
      return decodeSyncCheckpoint(raw, kek, userId ?? _vault.userId!);
    } catch (e) {
      throw SyncIntegrityException('Invalid encrypted sync checkpoint: $e');
    }
  }

  /// The commit_seq whose server token the checkpoint holds. It is below
  /// last_sync_seq when a snapshot ended below the GC floor: the pull
  /// cursor moved up to the floor, the token stays with the last commit seen.
  static int _commitTokenSeq(Map<String, dynamic> checkpoint) =>
      checkpoint['commit_token_seq'] as int? ??
      checkpoint['last_sync_seq'] as int;

  String _encryptSyncCheckpoint(
    int seq,
    String stateHash, {
    required String? commitToken,
    int? commitTokenSeq,
    Object? teamLog,
    Uint8List? kek,
    String? userId,
  }) {
    kek ??= _vault.currentKek;
    if (kek == null) throw StateError('Vault must be unlocked');
    final plaintext = Uint8List.fromList(
      utf8.encode(
        jsonEncode({
          'last_sync_seq': seq,
          'state_hash': stateHash,
          'state_v': stateHashVersion,
          'timestamp': DateTime.now().millisecondsSinceEpoch,
          'commit_token': ?commitToken,
          if (commitTokenSeq != null && commitTokenSeq != seq)
            'commit_token_seq': commitTokenSeq,
          // The team log head this phone saw (TL5).
          'team_log': ?teamLog,
        }),
      ),
    );
    final nonce = _crypto.randomBytes(_crypto.aeadNonceBytes);
    final ciphertext = _crypto.aeadEncrypt(
      plaintext: plaintext,
      additionalData: _checkpointAAD(userId),
      nonce: nonce,
      key: kek,
    );
    final packed = Uint8List(nonce.length + ciphertext.length)
      ..setRange(0, nonce.length, nonce)
      ..setRange(nonce.length, nonce.length + ciphertext.length, ciphertext);
    return 'enc:v1:${base64Encode(packed)}';
  }

  // ── Password changed on another device (review 2052248, finding 1) ──

  Future<DekRekeyCrypto> _rekeyCrypto(Uint8List? signingSecretKey) async {
    final kekDekId = await _db.getSetting('kek_dek_id');
    if (kekDekId == null) throw StateError('Local KEK id is missing');
    return CryptoServiceRekey(_crypto, kekDekId, signingSecretKey);
  }

  /// Own local DEKs [kek] cannot open (they need the previous password).
  Future<List<String>> unreadableOwnDeks(Uint8List kek, String? userId) async {
    // A device whose vault was never opened has no KEK id and no keys yet
    // (an empty phone recovering its account by password).
    if (await _db.getSetting('kek_dek_id') == null &&
        (await _db.getAllObjects()).isEmpty) {
      return const [];
    }
    return ownDeksNotUnder(
      rows: await _db.getAllObjects(),
      userId: userId,
      kek: kek,
      crypto: await _rekeyCrypto(null),
      isEnvelope: _crypto.isEncryptedEnvelope,
    );
  }

  /// D2 (R1, review C11): the key store holds rows and none of them under
  /// [kek] (a password change made elsewhere left them under the previous
  /// KEK; the move takes them along with the key rows).
  Future<bool> keptKeysBehind(Uint8List kek) async {
    final kekDekId = await _db.getSetting('kek_dek_id');
    if (kekDekId == null) return false;
    final kekIds = [
      for (final row in await (await _db.database).query(
        'key_store',
        columns: ['kek_id'],
        distinct: true,
      ))
        row['kek_id'],
    ];
    return kekIds.isNotEmpty && !kekIds.contains(keyStoreKekId(kekDekId, kek));
  }

  /// Move the local vault from [oldKek] to [newKek]: DEK wraps in place and
  /// the sync checkpoint, in one transaction. [oldKek] is the KEK this vault
  /// runs on: the caller opened its keypair with it. Safe to resume: wraps
  /// already under [newKek] stay.
  Future<void> rekeyLocalVault({
    required Uint8List oldKek,
    required Uint8List newKek,
    required String? checkpointUserId,
    required Uint8List signingSecretKey,
    Map<String, String> settings = const {},
  }) => _exclusive(
    () => _vault.whileKekFixed(() async {
      // R1 (review C11): before the KEK or the identity changes (an envelope
      // to the identity it replaces opens nothing afterwards).
      await _vault.keepAllOpenable();
      await _rekeyLocalVault(
        oldKek: oldKek,
        newKek: newKek,
        checkpointUserId: checkpointUserId,
        signingSecretKey: signingSecretKey,
        settings: settings,
      );
      // Review 7c10379 (R7-H): new keys and edits follow the move at once; a
      // sync waiting for the lock reads the checkpoint under the new KEK.
      _vault.localDeksMovedTo(newKek, signingSecretKey);
    }),
  );

  /// A new password goes to the server (SPEC sections 2 and 3,
  /// docs/ROOT_CAUSE_PLAN.md step 3.1): the new login record ([keyRotation])
  /// and every own DEK the server has, from [oldKek] to [newKek], in one
  /// request. Nothing of it is stored here: the caller takes the change over
  /// like one made elsewhere. Returns, once the server has it, the ids of the
  /// own DEKs that do not open here (they stay as they are). Throws
  /// [KeyChangeNotConfirmed] when no answer came; any other error means that
  /// nothing was changed. The keys are the caller's copies: a lock meanwhile
  /// wipes the vault's, and under a wiped KEK no DEK would open.
  Future<List<String>> advanceKeyEpoch({
    required String username,
    required String userId,
    required Uint8List oldKek,
    required Uint8List newKek,
    required Uint8List signingSecretKey,
    required Map<String, dynamic> keyRotation,
  }) => _exclusive(() async {
    var unsure = false; // a try the server may have taken: no answer came
    var unopened = const <String>[];
    for (var tries = 1; ; tries++) {
      var sending = false;
      try {
        await _sync(); // what the server has now, and what waits here goes out
        final plan = planKeyEpochDekRewrap(
          rows: await _db.getAllObjects(),
          userId: userId,
          oldKek: oldKek,
          newKek: newKek,
          crypto: await _rekeyCrypto(signingSecretKey),
          isEnvelope: _crypto.isEncryptedEnvelope,
        );
        unopened = plan.unopened;
        final body = await _stagedKeyChange(plan.objects);
        // Replacing key material needs a fresh challenge signed by this account.
        final challenge =
            (await _posted('/api/auth/challenge', {
                  'username': username,
                }))['challenge']
                as String;
        body['key_rotation'] = {
          ...keyRotation,
          'unopened_deks': unopened,
          'challenge': challenge,
          'signature': bytesToHex(
            _crypto.signAuthChallenge(hexToBytes(challenge), signingSecretKey),
          ),
        };
        sending = true;
        final reply = await _posted('/api/sync', body);
        _token = reply['token'] as String? ?? _token;
        return unopened;
      } catch (e) {
        final refused = sending
            ? e is SyncException && e.statusCode < 500
            : !isNoAnswer(e);
        unsure = unsure || (sending && !refused);
        // Only this change can have made the salt. After a try without an
        // answer it is asked for whatever the next one gets: the server takes
        // one of them and refuses the other as stale.
        final taken = unsure
            ? await _servesSalt(username, keyRotation['argon2_salt'] as String)
            : false;
        if (taken == true) return unopened;
        final last = tries == _keyChangeTries;
        if (unsure && (!refused || taken == null)) {
          if (last) throw const KeyChangeNotConfirmed();
        } else if (!refused || last || !_movedOn(e)) {
          rethrow;
        }
      }
    }
  });

  static const _keyChangeTries = 3;

  /// Something moved on since the pull the request was built on (or the token
  /// ran out): pull, build again.
  static bool _movedOn(Object e) =>
      e is SyncException &&
      (e.statusCode == 401 ||
          const {
            'atomic_batch_conflict',
            'key_change_misses_deks',
            'stale_key_epoch',
          }.contains(e.code));

  Future<Map<String, dynamic>> _posted(
    String path,
    Map<String, dynamic> body,
  ) async {
    final response = await _http.post(
      Uri.parse('$_serverUrl$path'),
      headers: _authHeaders(),
      body: jsonEncode(body),
    );
    _checkResponse(response, path);
    return jsonDecode(response.body) as Map<String, dynamic>;
  }

  /// Whether the server serves [salt] for [username] (null: no answer).
  Future<bool?> _servesSalt(String username, String salt) async {
    try {
      final meta = await fetchMeta(username: username);
      return (meta['argon2_salt'] as String?)?.toLowerCase() == salt;
    } catch (e) {
      debugPrint('The server does not say which password it has: $e');
      return null;
    }
  }

  /// The request that changes [objects] at the next key epoch; what does not
  /// fit into it is staged first.
  Future<Map<String, dynamic>> _stagedKeyChange(
    List<Map<String, dynamic>> objects,
  ) async {
    final chunks = splitForPush([
      for (final obj in objects)
        {
          ...obj,
          'payload': base64Encode(obj['payload'] as Uint8List),
          'signature': bytesToHex(obj['signature'] as Uint8List),
        },
    ]);
    final body = <String, dynamic>{
      'objects': chunks.isEmpty ? const [] : chunks.last,
      'atomic_batch': true,
      'key_epoch':
          (int.tryParse(await _db.getSetting('key_epoch') ?? '0') ?? 0) + 1,
    };
    if (chunks.length < 2) return body;
    const alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
    final batchId = [
      '0',
      for (final b in _crypto.randomBytes(25)) alphabet[b % 32],
    ].join();
    var staged = 0;
    for (final chunk in chunks.sublist(0, chunks.length - 1)) {
      await _posted('/api/sync/stage', {
        'batch_id': batchId,
        'start': staged,
        'objects': chunk,
      });
      staged += chunk.length;
    }
    return {...body, 'staged_batch_id': batchId, 'staged_count': staged};
  }

  /// Org recovery state: whether this account set it up (signed in: the
  /// server tells who set it up only to a session).
  Future<Map<String, dynamic>> orgRecoveryStatus() async {
    _ensureConfigured();
    final response = await _http.get(
      Uri.parse('$_serverUrl/api/org-recovery/status'),
      headers: _authHeaders(),
    );
    _checkResponse(response, 'org recovery status');
    return jsonDecode(response.body) as Map<String, dynamic>;
  }

  Future<void> _rekeyLocalVault({
    required Uint8List oldKek,
    required Uint8List newKek,
    required String? checkpointUserId,
    required Uint8List signingSecretKey,
    required Map<String, String> settings,
  }) async {
    final changed = planLocalDekRekey(
      rows: await _db.getAllObjects(),
      newKek: newKek,
      oldKek: oldKek,
      crypto: await _rekeyCrypto(signingSecretKey),
      isEnvelope: _crypto.isEncryptedEnvelope,
    );
    // Review d615826: taking over an identity rotation replaces the signing
    // key. Unsent rows kept the retired key's signature and the server
    // refused them on every push; they are re-signed with the account's key
    // (payload and version unchanged), in the same transaction.
    final signingPk = Uint8List.fromList(signingSecretKey.sublist(32, 64));
    final changedIds = {for (final row in changed) row['id']};
    for (final row in await _db.getDirtyObjects()) {
      final hash = row['payload_hash'];
      if (changedIds.contains(row['id']) || hash is! String) continue;
      if (_signedByMe(row, signingPk)) continue;
      changed.add(_signedAgain(row, signingSecretKey));
    }

    String? checkpointKey;
    String? encryptedCheckpoint;
    if (checkpointUserId != null && checkpointUserId.isNotEmpty) {
      Map<String, dynamic>? checkpoint;
      try {
        checkpoint = await _loadSyncCheckpoint(
          kek: newKek,
          userId: checkpointUserId,
        );
      } on SyncIntegrityException {
        checkpoint = await _loadSyncCheckpoint(
          kek: oldKek,
          userId: checkpointUserId,
        );
      }
      if (checkpoint != null) {
        final db = await _db.database;
        final kept = await statesBeforeKeep(db);
        final stateHash = await _computeStateHash(
          replacements: [
            for (final row in changed)
              if (isServerConfirmedRow(row))
                kept[row['id']] ?? await countedState(db, row),
          ],
        );
        checkpointKey = _checkpointKey(checkpointUserId);
        encryptedCheckpoint = _encryptSyncCheckpoint(
          checkpoint['last_sync_seq'] as int,
          stateHash,
          commitToken: checkpoint['commit_token'] as String?,
          commitTokenSeq: checkpoint['commit_token_seq'] as int?,
          teamLog: checkpoint['team_log'],
          kek: newKek,
          userId: checkpointUserId,
        );
      }
    }
    // R11-P0-3 (review 11 of de4a8891): the keys in the export files move with
    // the KEK; under the old one a password change left them unreadable. The
    // files go first: after a crash before the transaction a resume finds them
    // under either KEK.
    final kekDekId = await _db.getSetting('kek_dek_id');
    var moved = settings;
    if (kekDekId != null) {
      await _rewrapExportKeys(oldKek, newKek, kekDekId);
      // R12-N7 (review 12 of d70aba5): a file saved outside the app is not
      // among those re-wrapped above; the old KEK is kept under the new one,
      // so its import still opens it.
      final former = _formerKeksUnder(
        await _db.getSetting(VaultService.formerKeksSetting),
        oldKek,
        newKek,
        kekDekId,
      );
      if (former != null) {
        moved = {...moved, VaultService.formerKeksSetting: jsonEncode(former)};
      }
    }
    final keysKept = (await (await _db.database).query(
      'key_store',
      columns: ['slot'],
      limit: 1,
    )).isNotEmpty;
    if (changed.isEmpty &&
        encryptedCheckpoint == null &&
        moved == settings &&
        !keysKept) {
      return;
    }
    await _db.applyLocalRekey(
      rows: changed,
      checkpointKey: checkpointKey,
      encryptedCheckpoint: encryptedCheckpoint,
      settings: moved,
      // D2 (R1, review C11): the kept keys go under the new KEK in the same
      // transaction; the old password opens none of them.
      alsoInTransaction: (txn) =>
          rewrapKeyStore(txn, crypto: _crypto, oldKek: oldKek, newKek: newKek),
    );
  }

  /// [keys] (dek id -> base64 wrap) with each wrap under [oldKek] moved
  /// under [newKek]; null when none was. One under neither stays as it is.
  Map<String, String>? _rewrapKeys(
    Map<dynamic, dynamic> keys,
    Uint8List oldKek,
    Uint8List newKek,
    String kekDekId,
  ) {
    var any = false;
    final out = <String, String>{};
    for (final MapEntry(:key, :value) in keys.entries) {
      final dekId = key as String;
      out[dekId] = value as String;
      final raw = _crypto.unwrapDEKOrNull(value, oldKek, dekId);
      if (raw == null) continue;
      out[dekId] = base64Encode(_crypto.wrapDEK(raw, dekId, newKek, kekDekId));
      _crypto.zeroize(raw);
      any = true;
    }
    return any ? out : null;
  }

  /// The former KEKs ([raw], each under [oldKek]) and [oldKek] itself, all
  /// wrapped under [newKek]; null when the KEK did not change.
  List<String>? _formerKeksUnder(
    String? raw,
    Uint8List oldKek,
    Uint8List newKek,
    String kekDekId,
  ) {
    var differ = oldKek.length != newKek.length ? 1 : 0;
    for (var i = 0; i < oldKek.length && i < newKek.length; i++) {
      differ |= oldKek[i] ^ newKek[i];
    }
    if (differ == 0) return null;
    final keks = <Uint8List>[Uint8List.fromList(oldKek)];
    for (final wrapped in raw == null ? const [] : jsonDecode(raw) as List) {
      if (wrapped is! String) continue;
      final kek = _crypto.unwrapDEKOrNull(
        wrapped,
        oldKek,
        VaultService.formerKekId,
      );
      if (kek != null) keks.add(kek);
    }
    try {
      return [
        for (final kek in keks)
          base64Encode(
            _crypto.wrapDEK(kek, VaultService.formerKekId, newKek, kekDekId),
          ),
      ];
    } finally {
      for (final kek in keks) {
        _crypto.zeroize(kek);
      }
    }
  }

  Future<void> _rewrapExportKeys(
    Uint8List oldKek,
    Uint8List newKek,
    String kekDekId,
  ) async {
    final dir = await DatabaseService.exportDirectory();
    for (final file in dir.listSync().whereType<File>()) {
      final name = p.basename(file.path);
      if (!name.endsWith('.json') || !isExportFileName(name)) continue;
      final Object? body;
      try {
        body = jsonDecode(await file.readAsString());
      } on FormatException {
        continue; // not an export this phone wrote
      }
      if (body is! Map<String, dynamic>) continue;
      final keys = body['keys'];
      if (keys is! Map) continue;
      final moved = _rewrapKeys(keys, oldKek, newKek, kekDekId);
      if (moved == null) continue;
      body['keys'] = moved;
      final next = File('${file.path}.rewrap');
      await next.writeAsString(jsonEncode(body), flush: true);
      await next.rename(file.path);
    }
  }

  Future<String> _computeStateHash({
    List<Map<String, dynamic>> replacements = const [],
    bool replaceAll = false,
  }) async {
    final objects = <String, Map<String, dynamic>>{};
    if (!replaceAll) {
      final db = await _db.database;
      final kept = await statesBeforeKeep(db);
      for (final row in await _db.getAllObjects()) {
        if (!isServerConfirmedRow(row)) continue;
        objects[row['id'] as String] =
            kept[row['id']] ?? await countedState(db, row);
      }
      for (final conflict in await _db.getSyncConflicts()) {
        // web-p7 review 2 B1: a named conflict below a refused folder holds
        // no server copy (getSyncConflictShadows: the copies held aside).
        if (conflict.containsKey('below_refused_folder')) continue;
        // The server copy's signed fields (server_row; none kept before it).
        final raw = conflict['server_row'];
        final server = raw is String
            ? jsonDecode(raw) as Map<String, dynamic>
            : const <String, dynamic>{};
        objects[conflict['object_id'] as String] = {
          'id': conflict['object_id'] as String,
          'version': conflict['server_version'] as int,
          'payload': Uint8List.fromList(
            conflict['server_payload'] as List<int>,
          ),
          'parent_ref': server['parent_ref'],
          'is_deleted': server['is_deleted'],
          'object_type': conflict['object_type'],
          'target_user_id': server['target_user_id'],
        };
      }
    }
    for (final replacement in replacements) {
      objects[replacement['id'] as String] = replacement;
    }
    return computeStateHash(objects.values, _crypto);
  }

  /// The keypair this phone stores is the one the server holds now
  /// ([serverHash]: SHA-256 of the server's encrypted keypair).
  Future<bool> _holdsServerKeyMaterial(Object? serverHash) async {
    if (serverHash is! String || serverHash.isEmpty) return false;
    final local = await const FlutterSecureStorage(
      aOptions: AndroidOptions(encryptedSharedPreferences: true),
      iOptions: IOSOptions(
        accessibility: KeychainAccessibility.first_unlock_this_device,
      ),
    ).read(key: 'sezam_encrypted_keypair');
    if (local == null || local.isEmpty) return false;
    return _crypto.sha256Hex(hexToBytes(local)) == serverHash;
  }

  bool _signedByMe(Map<String, dynamic> row, Uint8List signingPk) {
    final signature = row['client_signature'];
    final hash = row['payload_hash'];
    if (signature is! Uint8List || hash is! String) return false;
    try {
      return _crypto.verifyDetached(
        signature: signature,
        message: _crypto.buildSyncSignatureData(
          id: row['id'] as String,
          objectType: row['object_type'] as String,
          parentRef: row['parent_ref'] as String?,
          targetUserId: row['target_user_id'] as String?,
          isDeleted: row['is_deleted'] as int? ?? 0,
          version: row['version'] as int,
          payloadHashHex: hash,
        ),
        publicKey: signingPk,
      );
    } catch (_) {
      return false;
    }
  }

  /// Stateful-phone run 48930588678 (f4b58dd): a copy this phone sent before
  /// the account's identity rotation, taken over here before a full resync,
  /// carries the earlier key's signature. Today's key alone left it out of
  /// the export, and the pull of a reseeded server without it lost it. A
  /// server refused as for [ownSigningKeyRing] leaves the log's keys.
  Future<List<Uint8List>> _accountSigningKeys() async {
    var ring = const <Uint8List>[];
    try {
      ring = await ownSigningKeyRing();
    } on SyncIntegrityException {
      // the trusted log's keys and today's still count
    }
    return _vault.accountSigningKeys(accountKeyRing: ring);
  }

  bool _signedByAccount(Map<String, dynamic> row, List<Uint8List> keys) =>
      keys.any((pk) => _signedByMe(row, pk));

  Map<String, dynamic> _signedAgain(Map<String, dynamic> row, Uint8List key) =>
      {
        ...row,
        'client_signature': _crypto.signSyncObject(
          id: row['id'] as String,
          objectType: row['object_type'] as String,
          parentRef: row['parent_ref'] as String?,
          targetUserId: row['target_user_id'] as String?,
          isDeleted: row['is_deleted'] as int? ?? 0,
          version: row['version'] as int,
          payloadHashHex: row['payload_hash'] as String,
          signingSecretKey: key,
        ),
      };

  Future<int> getDirtyObjectCount() async =>
      (await _db.getDirtyObjects()).length;

  /// The dirty rows ([rows]: those given instead) in an export file, with the
  /// keys they are sealed under wrapped under the KEK ([keys]: those given;
  /// R11-P0-3), and the [held] copies a full resync's pull may take
  /// (R12-N7, [encodeUnsentExport]).
  Future<({String path, List<Map<String, dynamic>> objects})?>
  _exportDirtyObjects({
    List<Map<String, dynamic>>? rows,
    Map<String, String>? keys,
    List<Map<String, dynamic>> held = const [],
  }) async {
    final exported = rows ?? await _db.getDirtyObjects();
    if (exported.isEmpty && held.isEmpty) return null;
    final wrapped =
        keys ??
        (_vault.isUnlocked
            ? await _vault.keysForExport(exported)
            : const <String, String>{});
    final dir = await DatabaseService.exportDirectory();
    final timestamp = DateTime.now().toUtc().toIso8601String().replaceAll(
      ':',
      '-',
    );
    final file = File(p.join(dir.path, 'sezam_unsent_$timestamp.json'));
    final objects = exported.map(_exportedRow).toList();
    await _writeExport(
      file,
      encodeUnsentExport(
        objects,
        keys: wrapped,
        held: held.map(_exportedRow).toList(),
      ),
    );
    return (path: file.path, objects: objects);
  }

  static Map<String, dynamic> _exportedRow(Map<String, dynamic> row) {
    final encoded = Map<String, dynamic>.from(row);
    encoded['payload'] = base64Encode(row['payload'] as Uint8List);
    final signature = row['client_signature'];
    encoded['client_signature'] = signature == null
        ? null
        : bytesToHex(signature as Uint8List);
    return encoded;
  }

  static Map<String, dynamic> _heldRow(Object? exported) {
    final row = Map<String, dynamic>.from(exported! as Map);
    row['payload'] = base64Decode(row['payload'] as String);
    final signature = row['client_signature'];
    row['client_signature'] = signature is String
        ? hexToBytes(signature)
        : null;
    return row;
  }

  /// Written beside [file] and moved over it: a crash leaves the old file
  /// whole, never half of the new one.
  static Future<void> _writeExport(File file, Uint8List bytes) async {
    final next = File('${file.path}.next');
    await next.writeAsBytes(bytes, flush: true);
    await next.rename(file.path);
  }

  /// R12-N7: the export a full resync wrote before its pull, with the held
  /// copies the server (as this phone now holds it) lost moved among its
  /// objects; removed when it then holds nothing. The pull is applied in one
  /// transaction, so before it nothing held is lost and after it the server's
  /// state is here. Null when the file is gone; untouched while the vault is
  /// locked (whose copies are this account's is not known then).
  Future<String?> _finishResyncExport(File file) async {
    if (_vault.signingPublicKey == null) return file.path;
    final body = jsonDecode(await file.readAsString()) as Map<String, dynamic>;
    final objects = List<Object?>.from(body['objects'] as List);
    final held = body.remove('held');
    if (held is List && held.isNotEmpty) {
      final lost = await _lostByServer(held.map(_heldRow).toList(), {
        for (final row in objects) (row! as Map)['id'] as String,
      });
      objects.addAll(lost.map(_exportedRow));
    }
    if (objects.isEmpty) {
      await file.delete();
      return null;
    }
    body['objects'] = objects;
    await _writeExport(file, Uint8List.fromList(utf8.encode(jsonEncode(body))));
    return file.path;
  }

  /// R12-N7: finishes each export a crash left between a full resync's
  /// pull and its last write ([_finishResyncExport]).
  Future<void> _finishInterruptedResyncExports() async {
    if (_vault.signingPublicKey == null) return;
    final dir = await DatabaseService.exportDirectory();
    for (final file in dir.listSync().whereType<File>()) {
      final name = p.basename(file.path);
      if (!name.endsWith('.json') || !isExportFileName(name)) continue;
      final Object? body;
      try {
        body = jsonDecode(await file.readAsString());
      } on FormatException {
        continue; // not an export this phone wrote
      }
      if (body is Map && body.containsKey('held')) {
        await _finishResyncExport(file);
      }
    }
  }

  /// R11-P0-3 (review 11 of de4a8891, as the web's R11-P0-1): of [held], the
  /// copies this account signed that the server, now pulled whole, lacks or
  /// holds older (the core decides, lost_by_server). An older server copy
  /// this account signed becomes the row's base. Another's may have been
  /// typed there since the server went back: the import keeps both.
  Future<List<Map<String, dynamic>>> _lostByServer(
    List<Map<String, dynamic>> held,
    Set<String> listed,
  ) async {
    if (held.isEmpty || _vault.signingPublicKey == null) return const [];
    final accountKeys = await _accountSigningKeys();
    final served = await _db.getAllObjects();
    // [held] is what this account signed or, in a team folder it writes, a
    // colleague did (R13 i9).
    final lost = lostByServerRows(held, served, (row) => true);
    final byId = {for (final row in held) row['id'] as String: row};
    final servedById = {for (final row in served) row['id'] as String: row};
    return [
      for (final item in lost)
        if (!listed.contains(item['id']) &&
            (item['conflict'] != true ||
                _signedByAccount(byId[item['id']]!, accountKeys)))
          {
            // The import takes what this account signed; the pull verified it.
            ..._signedAgain(byId[item['id']]!, _vault.signingSecretKey!),
            ...switch (item['base']) {
              {'version': final int v, 'hash': final String h}
                  when _signedByAccount(servedById[item['id']]!, accountKeys) =>
                {'base_version': v, 'base_hash': h},
              _ => {'base_version': null, 'base_hash': null},
            },
          },
    ];
  }

  /// The newest unsent-changes export a full resync left in the app folder
  /// (lockout review M4), so the user can still save it elsewhere.
  Future<File?> latestUnsentExport() async {
    final dir = await DatabaseService.exportDirectory();
    final files =
        dir.listSync().whereType<File>().where((f) {
          final name = p.basename(f.path);
          return name.endsWith('.json') && isExportFileName(name);
        }).toList()..sort(
          (a, b) => b.lastModifiedSync().compareTo(a.lastModifiedSync()),
        );
    return files.isEmpty ? null : files.first;
  }

  /// Explicit tombstone-GC recovery. Confirmation is mandatory before export,
  /// network access, or local mutation.
  Future<FullResyncResult> fullResync({required bool confirmed}) =>
      _exclusive(() => _fullResync(confirmed: confirmed));

  Future<FullResyncResult> _fullResync({required bool confirmed}) async {
    if (!confirmed) {
      throw StateError('Full resync requires explicit confirmation');
    }
    _ensureAuthenticated();
    await _finishInterruptedResyncExports();
    final dirty = await _db.getDirtyObjects();
    final dirtyCount = dirty.length;
    // R1 (review C11): what the mirror opens is kept before the server's
    // rows replace it.
    await _vault.keepAllOpenable();
    // R11-P0-3: what this phone holds, before the server's state replaces
    // it, and every key it is sealed under (a key held only for it is gone
    // after the next sync). The file first holds the queue (a failed pull
    // loses nothing), then also what the restored server lost.
    // R12-N7 (review 12 of d70aba5): those copies were only in memory from
    // the pull to the second write; the file holds them from before the pull.
    final accountKeys = _vault.signingPublicKey == null
        ? const <Uint8List>[]
        : await _accountSigningKeys();
    final held = [
      for (final row in await _db.getAllObjects())
        if (const {'node', 'entry', 'dek'}.contains(row['object_type']) &&
            (_signedByAccount(row, accountKeys) ||
                _vault.inTeamFolderIWrite(row)))
          row,
    ];
    final keys = _vault.isUnlocked
        ? await _vault.keysForExport([...dirty, ...held])
        : const <String, String>{};
    final written = await _exportDirtyObjects(
      rows: dirty,
      keys: keys,
      held: held,
    );
    final root = _vault.rootNodeId;
    final rootKey = _vault.isUnlocked
        ? _vault.allNodes.where((n) => n.id == root).firstOrNull?.dekId
        : null;
    // Killed before the root is back (below), the next push makes one.
    await _db.setSetting(VaultService.fullResyncSetting, '1');
    final pullResult = await _pull(fullResync: true);
    final export = written == null
        ? null
        : await _finishResyncExport(File(written.path));
    await _db.deleteSetting(serverRollbackSetting);
    await _db.deleteSetting(forgottenLogResyncSetting);
    // RC1 rule (b): the server's state wins; the unsent changes stay only in
    // the export file (Settings can apply them again by hand).
    if (_vault.isUnlocked) {
      await _vault.reloadData();
      if (_vault.allNodes.every((n) => n.id != _vault.rootNodeId)) {
        // phone-check: a server restored from before this account's root
        // reached it. Without a root this phone writes nothing, nor puts back
        // what the file holds; the same root goes back, as on the desktop
        // (a new one would be a second root beside another device's).
        for (final row in held) {
          if (row['id'] != root && row['id'] != rootKey) continue;
          await _db.upsertObject(
            id: row['id'] as String,
            objectType: row['object_type'] as String,
            payload: row['payload'] as Uint8List,
            ownerId: row['owner_id'] as String?,
            version: row['version'] as int,
            payloadHash: row['payload_hash'] as String?,
            clientSignature: row['client_signature'] as Uint8List?,
            queued: true,
          );
        }
        await _vault.reloadData();
      }
    }
    return FullResyncResult(
      pull: pullResult,
      dirtyCount: dirtyCount,
      dirtyExportPath: export,
    );
  }

  /// web-p7 review 7 B1: the row of a copy a full resync refuses that this
  /// phone keeps ([row]: the one it holds). Its queued change is in the
  /// export file (rule b), so the row goes back to the copy held when the
  /// change was queued (queued_base.dart): kept queued, a folder 'Keep my
  /// changes' put back went out over the refused copy again, which the
  /// server refuses for good to a member who may not write where it is, and
  /// an edit stayed queued in the same conflict. A new folder or item, and
  /// an item with no copy held, are only in the file; a folder with none
  /// held (queued by an older Sezam) stays as it is here, not queued.
  Future<Map<String, Object?>?> _heldThroughResync(
    Map<String, Object?>? row,
  ) async {
    if (row == null || row['queued'] != 1) return row;
    final held = await queuedBaseOf(await _db.database, row['id']! as String);
    if (held != null) return held;
    if (row['base_version'] == null || row['object_type'] == 'entry') {
      return null;
    }
    return {
      for (final MapEntry(:key, :value) in row.entries)
        if (key != 'queued') key: value,
    };
  }

  /// Pull new objects from server since last known commit_seq.
  Future<PullResult> pull() => _exclusive(() async {
    _toTell(await _pull(fullResync: false));
    return _told()!;
  });

  bool _ownKeysAsked = false;

  /// What the pulls brought or have to tell the user; the push, pull or sync
  /// that ends next reports it, also when the one that made them failed.
  PullResult? _untold;

  void _toTell(PullResult now) {
    final before = _untold;
    _untold = before == null
        ? now
        : PullResult(
            newObjects: before.newObjects + now.newObjects,
            maxCommitSeq: now.maxCommitSeq,
            conflicts: {
              for (final c in [...before.conflicts, ...now.conflicts]) c.id: c,
            }.values.toList(),
            equivocations: {
              ...before.equivocations,
              ...now.equivocations,
            }.toList(),
            heldForRetiredKey: now.heldForRetiredKey,
            notServed: now.notServed,
          );
  }

  PullResult? _told() {
    final result = _untold;
    _untold = null;
    return result;
  }

  Future<PullResult> _pull({required bool fullResync}) async {
    _ensureAuthenticated();
    // A full resync finished those before it wrote its own.
    if (!fullResync) await _finishInterruptedResyncExports();

    final checkpoint = await _loadSyncCheckpoint();
    final storedSeq = await _db.getLastCommitSeq();
    if (checkpoint != null && checkpoint['last_sync_seq'] != storedSeq) {
      throw const SyncIntegrityException(
        'Sync sequence does not match the authenticated checkpoint',
      );
    }
    final lastSeq = fullResync
        ? 0
        : (checkpoint?['last_sync_seq'] as int? ?? storedSeq);
    // SPEC G4: an own key nothing on this phone opens. The server's copy of
    // it lies below the checkpoint, no delta brings it: asked for once.
    final ownKeysToo =
        !fullResync &&
        lastSeq > 0 &&
        !_ownKeysAsked &&
        _vault.isUnlocked &&
        _vault.hasDeadOwnKeys;
    var query = fullResync || ownKeysToo
        ? 'since_commit_seq=0&full_resync=true'
        : 'since_commit_seq=$lastSeq';
    // Review 7c10379 (as desktop SM7 and web SM71): a server restored from a
    // backup that other devices pushed past this checkpoint again hands the
    // same commit_seq out for other commits. Its head is not behind, so only
    // the token of the commit this phone saw at the checkpoint tells.
    final checkSeq = checkpoint == null ? 0 : _commitTokenSeq(checkpoint);
    final checkToken = checkSeq > 0
        ? checkpoint!['commit_token'] as String?
        : null;
    final checkQuery = checkToken == null
        ? ''
        : '&check_seq=$checkSeq'
              '&check_token=${Uri.encodeQueryComponent(checkToken)}';
    // Review d150605 #5: once the server went back behind the checkpoint,
    // what it commits again reuses sequence numbers this device has passed;
    // a delta pull would skip it even after the head moves on.
    // R11-P0-4 (review 11 of de4a8891): the flag no longer stops the pull
    // before it asks; a reply that matches the checkpoint clears it.
    final rollbackHead = await _db.getSetting(serverRollbackSetting);
    if (!fullResync &&
        await _db.getSetting(forgottenLogResyncSetting) != null) {
      throw const FullResyncRequiredException(
        'Unsent changes were exported and dropped when this phone left the lost team log; '
        "a full resync puts the server's copy back in their place",
      );
    }

    var response = await _http.get(
      Uri.parse('$_serverUrl/api/sync?$query$checkQuery'),
      headers: _authHeaders(),
    );

    // No ETag / 304 (sync redesign S2): the checkpoint is the only pull state.
    // R11-P0-4 (review 11 of de4a8891): a 410 says the server collected
    // tombstones past this checkpoint (the phone was away longer than they
    // are kept), not that it went back. The pull asks from 0, gated as any
    // other; the queue stays and is sent, and what the list from 0 leaves
    // out of what it held stays and is named (R12-N1, notServedRows below).
    final gone =
        !fullResync &&
        response.statusCode == 410 &&
        pullGate(
              lastSeq,
              checkToken,
              const {},
              rollbackPending: false,
              recheck: false,
              gone: true,
            ) ==
            'from_zero';
    final fromZero = gone || ownKeysToo;
    if (gone) {
      query = 'since_commit_seq=0&full_resync=true';
      response = await _http.get(
        Uri.parse('$_serverUrl/api/sync?$query$checkQuery'),
        headers: _authHeaders(),
      );
    }
    if (response.statusCode == 410) {
      throw const FullResyncRequiredException(
        'Server compacted past the authenticated checkpoint; explicit full resync is required',
      );
    }

    _checkResponse(response, 'pull');
    if (ownKeysToo) _ownKeysAsked = true;

    var data = jsonDecode(response.body) as Map<String, dynamic>;
    // May the reply be applied: the shared sync core decides
    // (core/src/gate.rs), as on the desktop and the web. A full resync is
    // applied anyway; the answer tells it whether the server went back.
    // A 410 threw FullResyncRequiredException above.
    Object? gateOf(Map<String, dynamic> reply, bool recheck) => pullGate(
      lastSeq,
      checkToken,
      reply,
      rollbackPending: !fullResync && rollbackHead != null,
      recheck: recheck,
    );

    var gate = gateOf(data, false);
    if (gate == 'recheck') {
      // R11-P0-4: one unsigned reply does not make the server one that went
      // back; the same request is asked again.
      response = await _http.get(
        Uri.parse('$_serverUrl/api/sync?$query$checkQuery'),
        headers: _authHeaders(),
      );
      if (response.statusCode == 410) {
        throw const FullResyncRequiredException(
          'Server compacted past the authenticated checkpoint; explicit full resync is required',
        );
      }
      _checkResponse(response, 'pull');
      data = jsonDecode(response.body) as Map<String, dynamic>;
      gate = gateOf(data, true);
    }
    final head = data['head_commit_seq'];
    if (!fullResync && gate == 'apply' && rollbackHead != null) {
      await _db.deleteSetting(serverRollbackSetting);
    }
    if (!fullResync && gate == 'rollback_pending') {
      throw FullResyncRequiredException(
        'The server went back to commit_seq $rollbackHead, below this '
        "device's checkpoint $lastSeq (restored from a backup?); a full "
        'resync is required',
      );
    }
    if (!fullResync && gate == 'head_behind') {
      await _db.setSetting(serverRollbackSetting, head.toString());
      throw FullResyncRequiredException(
        'Sync rollback detected: server head commit_seq $head < local '
        'checkpoint $lastSeq (restored from a backup?); a full resync is required',
      );
    }
    if (!fullResync && gate == 'reissued') {
      await _db.setSetting(
        serverRollbackSetting,
        '${head is int ? head : checkSeq}',
      );
      throw FullResyncRequiredException(
        'Sync rollback detected: the server committed commit_seq $checkSeq '
        'again for another change (restored from a backup?); a full resync '
        'is required',
      );
    }
    final pagedObjects = List<dynamic>.from(data['objects'] as List? ?? []);
    var previousCursor = fromZero ? 0 : lastSeq;
    while (data['has_more'] == true) {
      final nextCursor = data['next_cursor'];
      final pageMax = data['max_commit_seq'];
      if (nextCursor is! int ||
          pageMax is! int ||
          nextCursor <= previousCursor ||
          nextCursor != pageMax) {
        throw const SyncIntegrityException(
          'Invalid continuation cursor in sync response',
        );
      }
      previousCursor = nextCursor;
      response = await _http.get(
        Uri.parse('$_serverUrl/api/sync?$query&cursor=$nextCursor'),
        headers: _authHeaders(),
      );
      _checkResponse(response, 'pull continuation');
      data = jsonDecode(response.body) as Map<String, dynamic>;
      pagedObjects.addAll(data['objects'] as List? ?? []);
    }
    data['objects'] = pagedObjects;
    // Review 1141a20 (R9-G): the last page's head, as on the desktop. Objects
    // of a later page can need log records the first page's head has not
    // reached yet (a team folder shared while the pages were fetched).
    final teamLogHead = data['team_log_head'];

    final localKeyEpoch =
        int.tryParse(await _db.getSetting('key_epoch') ?? '0') ?? 0;
    final serverKeyEpoch = data['key_epoch'] ?? localKeyEpoch;
    if (serverKeyEpoch is! int || serverKeyEpoch < 0) {
      throw const SyncIntegrityException('Invalid key_epoch in sync response');
    }
    // Another epoch (a newer one, or the older one of a server restored from a
    // backup, d615826, SM12) is taken over only with the key material it
    // belongs to: the server says which it has, and this phone opened its own
    // with the KEK it runs on. Else its new keys would go out under a KEK no
    // other device opens (review 7c10379 H9), so the app asks for the
    // server's password (adoptPasswordChangedElsewhere).
    final adoptKeyEpoch = serverKeyEpoch != localKeyEpoch;
    if (adoptKeyEpoch &&
        !await _holdsServerKeyMaterial(data['key_material_hash'])) {
      throw KeyEpochStaleException(serverKeyEpoch);
    }
    final objects = data['objects'] as List? ?? [];
    final maxSeq = data['max_commit_seq'];
    if (maxSeq is! int || maxSeq < 0) {
      throw const SyncIntegrityException(
        'Invalid max_commit_seq in sync response',
      );
    }

    final signingPk = _vault.signingPublicKey;
    final currentUserId = _vault.userId;
    if (signingPk == null || currentUserId == null || currentUserId.isEmpty) {
      throw const SyncIntegrityException(
        'Vault signing identity is required to verify sync objects',
      );
    }
    // The log this pull brings decides which keys it retired (capability run
    // 294), as on the desktop: a fresh phone holds no log of its own yet.
    final teamLog = await _syncTeamLog(teamLogHead, checkpoint);
    final authorKeys = <String, List<Uint8List>>{};
    final vouchedBySigner = <String, Set<String>>{};
    final listsByPoster = <String, Set<String>>{};
    List<Map<String, dynamic>>? heldRows;
    bool? voucherLogTrusted;
    final verified = <Map<String, dynamic>>[];
    final stateReplacements = <Map<String, dynamic>>[];
    // Review 8595ec1 (R10-C): what the log refused for want of write access
    // and now allows is judged again with this pull (verified as served).
    // A full resync's snapshot decides them all again.
    final noWriteAccess = fullResync
        ? <String, dynamic>{}
        : Map<String, dynamic>.from(
            jsonDecode(
                  await _db.getSetting(teamLogNoWriteAccessSetting) ?? '{}',
                )
                as Map,
          );
    final inBatch = {for (final obj in objects) (obj as Map)['id']};
    final revived = teamLog == null || noWriteAccess.isEmpty || fullResync
        ? const <Map<String, dynamic>>[]
        : [
            for (final obj in writesTheLogNowAllows(noWriteAccess, {
              for (final row in await _db.getAllObjects())
                row['id'] as String: row,
            }, teamLog.team))
              if (!inBatch.contains(obj['id'])) obj,
          ];
    final revivedIds = {for (final obj in revived) obj['id'] as String};
    // #517, as the desktop's RETIRED_KEY_HELD_META (f8e2297): what a key the
    // log retired signed waits, never applied, and is judged again on every
    // pull (a delta pull does not send it again); a full resync holds only
    // what the server still serves (a lie it no longer serves goes).
    final heldBefore = fullResync
        ? const <Map<String, dynamic>>[]
        : [
            for (final obj
                in (jsonDecode(
                          await _db.getSetting(retiredKeyHeldSetting) ?? '{}',
                        )
                        as Map)
                    .values)
              if (!inBatch.contains((obj as Map)['id']) &&
                  !revivedIds.contains(obj['id']))
                Map<String, dynamic>.from(obj),
          ];
    final heldForRetiredKey = <String, Map<String, dynamic>>{};

    // Verify the complete response before mutating local state. What the
    // phone saw of each object is judged by the core (signer_outcomes,
    // R11-P1-4): a signer whose keys or voucher lists did not come waits,
    // this account's own objects never fail the pull, and a malformed,
    // unsigned, payload-hash-mismatched or forged object of another account
    // aborts the whole pull, preserving both checkpoint and sequence.
    final judged = [...revived, ...heldBefore, ...objects];
    final keysMissing = <String>{};
    final listsMissing = <String>{};
    final checked =
        <
          ({
            Map obj,
            PullObject pullObj,
            Uint8List? payload,
            SignerCheck seen,
            String why,
          })
        >[];
    for (final obj in judged) {
      final pullObj = PullObject.fromJson(obj as Map<String, dynamic>);
      final signerId = pullObj.signatureUserId;
      final seen = SignerCheck(own: signerId == currentUserId);
      Uint8List? payloadBytes;
      try {
        payloadBytes = base64Decode(pullObj.payload);
      } catch (e) {
        checked.add((
          obj: obj,
          pullObj: pullObj,
          payload: null,
          seen: seen,
          why: 'invalid payload encoding',
        ));
        continue;
      }
      void check(String why) => checked.add((
        obj: obj,
        pullObj: pullObj,
        payload: payloadBytes,
        seen: seen,
        why: why,
      ));
      if (_crypto.sha256Hex(payloadBytes) !=
          pullObj.payloadHash.toLowerCase()) {
        check('payload_hash does not match ciphertext');
        continue;
      }
      final sigHex = pullObj.clientSignature;
      if (sigHex == null || sigHex.isEmpty) {
        check('missing client signature');
        continue;
      }
      if (keysMissing.contains(signerId)) {
        seen.keysMissing = true;
        check('the keys of signer $signerId did not come');
        continue;
      }
      try {
        var unavailable = false;
        final List<Uint8List> authorPks;
        try {
          authorPks =
              authorKeys[signerId] ??
              await resolveAuthorSigningKeys(
                ownerId: signerId,
                currentUserId: currentUserId,
                currentUserSigningPk: signingPk,
                loadKnownKey: _db.getKnownKey,
                fetchPublicKeys: (userId) async {
                  try {
                    return await _fetchPublicKeys(userId);
                  } catch (_) {
                    unavailable = true;
                    rethrow;
                  }
                },
                saveKnownKey: _db.upsertKnownKey,
              );
        } on SyncIntegrityException {
          if (!unavailable) rethrow;
          keysMissing.add(signerId);
          seen.keysMissing = true;
          check('the keys of signer $signerId did not come');
          continue;
        }
        authorKeys[signerId] = authorPks;
        if (authorPks.length > 1 && !vouchedBySigner.containsKey(signerId)) {
          // Capability review run 480: an account that rotated before #443
          // and never syncs again has no list; this account's own lists (its
          // other devices hold the versions), a current admin's, and what
          // this phone holds vouch as well. R11-P1-4: lists that did not
          // come are no empty list; what needs one waits.
          Future<Set<String>> listsOf(String poster, Uint8List key) async {
            final cached = listsByPoster['$poster:${bytesToHex(key)}'];
            if (cached != null) return cached;
            final Object? lists;
            try {
              lists = await fetchKeyVoucherLists(poster);
            } on Exception catch (e) {
              debugPrint('No key vouchers for $poster: $e');
              listsMissing.add(signerId);
              return const <String>{};
            }
            return listsByPoster['$poster:${bytesToHex(key)}'] = vouchedEntries(
              poster,
              key,
              lists,
            );
          }

          // Whose lists count is the core's (core/src/trust.rs,
          // R11-P2-1b): admins only of a log this phone trusts (R17-L).
          voucherLogTrusted ??=
              teamLog != null &&
              localTeamLogTrusted(
                teamLog,
                await readConfirmedTeamGenesis(currentUserId),
                currentUserId,
                bytesToHex(signingPk),
                _vault.encryptionPublicKey == null
                    ? null
                    : bytesToHex(_vault.encryptionPublicKey!),
              );
          final out = <String>{};
          for (final (poster, key) in voucherPosters(
            signerId,
            bytesToHex(authorPks.first),
            currentUserId,
            bytesToHex(signingPk),
            teamLog?.team,
            voucherLogTrusted,
          )) {
            out.addAll(await listsOf(poster, hexToBytes(key)));
          }
          heldRows ??= await _db.getAllObjects();
          vouchedBySigner[signerId] = out
            ..addAll(
              heldVoucherKeys([
                for (final row in heldRows)
                  if (_signerOf(row) == signerId) row,
              ], (_) => authorPks),
            );
        }
        // R17-N1: the entry names the whole signed message, signer and key.
        String entryKey(Uint8List key) {
          final entry = keyVoucherObjectEntry(
            id: pullObj.id,
            objectType: pullObj.objectType,
            parentRef: pullObj.parentRef,
            targetUserId: pullObj.targetUserId,
            isDeleted: pullObj.isDeleted,
            version: pullObj.version,
            payloadHash: pullObj.payloadHash,
            signerId: signerId,
            signingPk: key,
          );
          return entry == null
              ? ''
              : keyVoucherKey(entry.$1, entry.$2, entry.$3);
        }

        try {
          final signature = hexToBytes(sigHex);
          final message = _crypto.buildSyncSignatureData(
            id: pullObj.id,
            objectType: pullObj.objectType,
            parentRef: pullObj.parentRef,
            targetUserId: pullObj.targetUserId,
            isDeleted: pullObj.isDeleted,
            version: pullObj.version,
            payloadHashHex: pullObj.payloadHash,
          );
          seen.verified = authorPks.any(
            (authorPk) =>
                keyMayVouch(
                  authorPk,
                  authorPks,
                  () => vouchedBySigner[signerId] ?? const <String>{},
                  entryKey(authorPk),
                ) &&
                (!_sameBytes(authorPks.first, authorPk) ||
                    !TeamLog.signingKeyRetired(
                      teamLog?.team,
                      signerId,
                      bytesToHex(authorPk),
                    )) &&
                _crypto.verifyDetached(
                  signature: signature,
                  message: message,
                  publicKey: authorPk,
                ),
          );
          // #517, as the desktop's pull (f8e2297): what verifies only under
          // a signing key the log named for its signer and has retired (a
          // server restored behind that account's key change, or a forgery
          // under a leaked retired key) waits; the rest comes in.
          seen.retiredSigned =
              !seen.verified &&
              !revivedIds.contains(pullObj.id) &&
              _signedByALogRetiredKey(
                teamLog?.team,
                signerId,
                signature,
                message,
              );
        } catch (e) {
          seen.verified = false;
        }
        seen.listsMissing = listsMissing.contains(signerId);
        check('invalid Ed25519 signature');
      } on SyncIntegrityException catch (e) {
        // A kept copy that no longer verifies (its key retired since) is
        // dropped; it never fails the pull of what the server sends now.
        if (!revivedIds.remove(pullObj.id)) rethrow;
        noWriteAccess.remove(pullObj.id);
        debugPrint('Dropped the kept copy ${pullObj.id}: ${e.message}');
      }
    }
    final decided = signerOutcomes([for (final c in checked) c.seen]);
    if (decided.teamRefused) {
      debugPrint(
        'Signers whose keys or voucher lists did not come wait this pull: '
        '${{...keysMissing, ...listsMissing}.join(', ')}',
      );
    }
    for (final (i, c) in checked.indexed) {
      final outcome = decided.outcomes[i];
      if (outcome == 'apply') {
        verified.add({'object': c.pullObj, 'payload': c.payload});
        stateReplacements.add({
          'id': c.pullObj.id,
          'version': c.pullObj.version,
          'payload': c.payload,
          'parent_ref': c.pullObj.parentRef,
          'is_deleted': c.pullObj.isDeleted,
          'object_type': c.pullObj.objectType,
          'target_user_id': c.pullObj.targetUserId,
        });
      } else if (revivedIds.remove(c.pullObj.id)) {
        // A kept copy that no longer verifies is dropped (above).
        noWriteAccess.remove(c.pullObj.id);
      } else if (outcome == 'hold' || outcome == 'withhold') {
        // Withheld: never applied; it waits with what a retired key signed
        // and is judged again on every pull (a delta pull does not send it).
        heldForRetiredKey[c.pullObj.id] = Map<String, dynamic>.from(c.obj);
      } else {
        throw SyncIntegrityException(
          'REJECT object ${c.pullObj.id} — ${c.why}',
        );
      }
    }
    final heldIds = {...heldForRetiredKey.keys};
    if (heldForRetiredKey.isNotEmpty) {
      final rows = {
        for (final row in await _db.getAllObjects()) row['id'] as String: row,
      };
      // The copy this phone holds at that version (or later) stays; a
      // retired key signing it again is nothing to wait for. (Of an unsent
      // change that is its base: what the server says of the change itself,
      // that it arrived too, waits.)
      heldForRetiredKey.removeWhere((id, obj) {
        final row = rows[id];
        final has = row?[row['queued'] == 1 ? 'base_version' : 'version'];
        return has is int && has >= (obj['version'] as int? ?? 0);
      });
      _holdAuditChildren(verified, heldForRetiredKey, {
        for (final obj in judged) (obj as Map)['id'] as String: obj,
      });
      heldIds.addAll(heldForRetiredKey.keys);
      stateReplacements.removeWhere((r) => heldIds.contains(r['id']));
    }

    final candidateAudits = <String, Map<String, Object>>{};
    if (!fullResync) {
      for (final row in await _db.getAllObjects()) {
        if (row['object_type'] == 'audit' && row['is_deleted'] != 1) {
          candidateAudits[row['id'] as String] = {
            'payload': row['payload'] as Uint8List,
            'version': row['version'] as int,
          };
        }
      }
    }
    for (final item in verified) {
      final pullObj = item['object'] as PullObject;
      if (pullObj.objectType == 'audit') {
        candidateAudits[pullObj.id] = {
          'payload': item['payload'] as Uint8List,
          'version': pullObj.version,
          'is_deleted': pullObj.isDeleted != 0,
        };
      }
    }

    final auditRecords = <CanonicalAuditRecord>[];
    for (final entry in candidateAudits.entries) {
      final record = parseCanonicalAuditRecord(
        entry.key,
        entry.value['payload']! as Uint8List,
        entry.value['version']! as int,
        isDeleted: entry.value['is_deleted'] == true,
      );
      var actorPks = authorKeys[record.actorId];
      if (actorPks == null) {
        var unavailable = false;
        try {
          actorPks = await resolveAuthorSigningKeys(
            ownerId: record.actorId,
            currentUserId: currentUserId,
            currentUserSigningPk: signingPk,
            loadKnownKey: _db.getKnownKey,
            fetchPublicKeys: (userId) async {
              try {
                return await _fetchPublicKeys(userId);
              } catch (_) {
                unavailable = true;
                rethrow;
              }
            },
            saveKnownKey: _db.upsertKnownKey,
          );
        } on SyncIntegrityException {
          // R19 (manual stateful-deep 46855934415, SecondAdminMachine@48):
          // after a reseed the emptied server has no account for a member
          // until its own 'sezam server rejoin', and the reseed sent back
          // the audit record of a re-key that member made as admin. The
          // keys the trusted log names for it, as the desktop's
          // _log_member_key_ring and the web's webLogMemberSigningPks.
          voucherLogTrusted ??=
              teamLog != null &&
              localTeamLogTrusted(
                teamLog,
                await readConfirmedTeamGenesis(currentUserId),
                currentUserId,
                bytesToHex(signingPk),
                _vault.encryptionPublicKey == null
                    ? null
                    : bytesToHex(_vault.encryptionPublicKey!),
              );
          final logged = unavailable && voucherLogTrusted
              ? logMemberSigningKeys(teamLog!, record.actorId)
              : const <Uint8List>[];
          if (logged.isEmpty) rethrow;
          actorPks = logged;
        }
        authorKeys[record.actorId] = actorPks;
      }
      final canonical = buildAuditCanonical(record);
      if (!actorPks.any(
        (actorPk) => _crypto.verifyDetached(
          signature: record.signature,
          message: canonical,
          publicKey: actorPk,
        ),
      )) {
        throw SyncIntegrityException(
          'REJECT audit ${record.id} — invalid audit signature',
        );
      }
      auditRecords.add(record);
    }
    validateAuditDag(auditRecords);

    // RC1 rule (b), operator 2026-12-03: a full resync takes the server's
    // state; nothing the server lost is kept or sent again (the unsent rows
    // are in the export file).

    // TL5 (§4.3.4, §6): follow the server's team log, then let it decide
    // what lands in a team folder. A change it refuses is not applied; the
    // copy this phone held stays (a full resync keeps it too).
    final heldBack = <Map<String, dynamic>>[];
    if (fullResync && heldIds.isNotEmpty) {
      // The copy this phone held of what waits stays as it is (the
      // desktop's full resync keeps its row).
      for (final row in await _db.getAllObjects()) {
        if (heldIds.contains(row['id'])) {
          heldBack.add(Map<String, dynamic>.from(row));
          stateReplacements.add(await countedState(await _db.database, row));
        }
      }
    }
    final refusalReasons = <String, String>{};
    // web-p7 review 2 B1: (version, hash) of each copy refused here
    // (below_refused.dart).
    final refusedHeld = <String, List<Object?>>{};
    final held = {
      for (final row in await _db.getAllObjects()) row['id'] as String: row,
    };
    final pulledRows = [
      for (final item in verified)
        {
          'id': (item['object'] as PullObject).id,
          'object_type': (item['object'] as PullObject).objectType,
          'parent_ref': (item['object'] as PullObject).parentRef,
          'signer_id': (item['object'] as PullObject).signatureUserId,
          'target_user_id': (item['object'] as PullObject).targetUserId,
          'access_level': (item['object'] as PullObject).accessLevel,
          'payload': item['payload'],
          'is_deleted': (item['object'] as PullObject).isDeleted,
        },
    ];
    final refused = teamLog == null
        ? <String>{}
        : teamLogRefusedPulls(
            pulledRows,
            {
              ...held,
              // Not as deleted here and unsent: a stranger's delete of what the
              // server has would pass, and end this one.
              for (final MapEntry(key: id, value: row) in held.entries)
                if (row['queued'] == 1)
                  if (await queuedBaseOf(await _db.database, id)
                      case final had?)
                    id: had,
            },
            teamLog.team,
            currentUserId,
            ownEncryptionPk: _vault.encryptionPublicKey == null
                ? null
                : bytesToHex(_vault.encryptionPublicKey!),
            reasons: refusalReasons,
          );
    // Where the log has no say, what this phone would not show takes the
    // place of nothing either.
    refused.addAll(
      hiddenOverMine(
        [
          for (final row in pulledRows)
            if (!refused.contains(row['id'])) row,
        ],
        held,
        currentUserId,
        team: teamLog?.team,
        teamAdmins: teamLog == null
            ? null
            : logAdmins(teamLog.records, teamLog.team),
      ),
    );
    final served = {
      for (final obj in [...revived, ...objects]) (obj as Map)['id']: obj,
    };
    for (final item in verified) {
      final pullObj = item['object'] as PullObject;
      noWriteAccess.remove(pullObj.id); // this copy decides now
      if (const {
            teamLogNoWriteAccess,
            teamLogUnknownKey,
          }.contains(refusalReasons[pullObj.id]) &&
          pullObj.isDeleted == 0) {
        noWriteAccess[pullObj.id] = served[pullObj.id];
      }
    }
    // (Only a folder or item copy this phone holds is ever asked for: the
    // walk goes up its own tree, the copy of a change is its own.)
    for (final item in verified) {
      final pullObj = item['object'] as PullObject;
      if (refused.contains(pullObj.id)) {
        refusedHeld[pullObj.id] = [pullObj.version, pullObj.payloadHash];
      }
    }
    verified.removeWhere(
      (item) => refused.contains((item['object'] as PullObject).id),
    );
    stateReplacements.removeWhere((r) => refused.contains(r['id']));
    if (fullResync) {
      for (final id in refused) {
        final row = await _heldThroughResync(held[id]);
        if (row == null) continue;
        heldBack.add(Map<String, dynamic>.from(row));
        stateReplacements.add(await countedState(await _db.database, row));
      }
    }

    final equivocations = <String>[];
    if (!fullResync) {
      // Review c78fd19: an older copy (or another one of the version held)
      // does not replace the server copy this phone holds.
      final floor = data['gc_floor_seq'];
      final keptByResync = await keptThroughResync(await _db.database);
      final questions = {
        for (final c in await _db.getSyncConflictShadows()) c['object_id']: c,
      };
      // The server's newest copy held here: an unsent change is none, but the
      // copy it has a question about is. That one gives way to a newer only.
      Map<String, dynamic>? newest(String id) {
        final row = held[id];
        if (row?['queued'] == 1) return questionCopy(questions[id]);
        return keptByResync(row) ? null : row;
      }

      final decisions = {
        for (final item in verified)
          (item['object'] as PullObject).id: heldDecision(
            newest((item['object'] as PullObject).id),
            objectType: (item['object'] as PullObject).objectType,
            version: (item['object'] as PullObject).version,
            hash: (item['object'] as PullObject).payloadHash,
            gcFloor: floor is int ? floor : 0,
            parentRef: (item['object'] as PullObject).parentRef,
            targetUserId: (item['object'] as PullObject).targetUserId,
            isDeleted: (item['object'] as PullObject).isDeleted == 1,
          ),
      };
      final stale = {
        for (final e in decisions.entries)
          if (e.value == 'keep_held' || e.value == 'equivocation') e.key,
        // Older than what an unsent change builds on: nothing of it is taken,
        // so nothing of it counts.
        for (final item in verified)
          if (held[(item['object'] as PullObject).id] case {
            'queued': 1,
            'base_version': final int base,
          } when (item['object'] as PullObject).version < base)
            (item['object'] as PullObject).id,
      };
      equivocations.addAll([
        for (final e in decisions.entries)
          if (e.value == 'equivocation') e.key,
      ]);
      verified.removeWhere(
        (item) => stale.contains((item['object'] as PullObject).id),
      );
      stateReplacements.removeWhere((r) => stale.contains(r['id']));
    }

    final servedIds = {
      for (final obj in pagedObjects) (obj as Map)['id'] as String,
    };
    final notServed = fromZero
        ? notServedRows(await _db.getAllObjects(), servedIds)
        : const <String>{};
    final candidateStateHash = await _computeStateHash(
      replacements: stateReplacements,
      replaceAll: fullResync,
    );
    if (checkpoint != null && !fullResync) {
      if (checkpoint['state_v'] != stateHashVersion) {
        // R11 part 3: no formula from before R17-N1.
        throw const SyncIntegrityException(
          "This phone's sync checkpoint is from an older Sezam. Remove the "
          'vault from this phone and connect it again.',
        );
      }
      final previousSeq = checkpoint['last_sync_seq'] as int;
      final previousHash = checkpoint['state_hash'] as String;
      // Applying only writes the log now allows, or what waited and verifies
      // now (R11-P1-4, both served before), changes the state at this seq
      // here, not on the server.
      bool served(Map<String, dynamic> item) =>
          inBatch.contains((item['object'] as PullObject).id);
      final servedNow = verified.any(served);
      final appliedAgain = !verified.every(served);
      // The shared sync core decides (core/src/gate.rs check_state).
      final verdict =
          syncCore('check_state', {
                'stored': {'seq': previousSeq, 'state_hash': previousHash},
                'candidate': {
                  'max_commit_seq': maxSeq,
                  'state_hash': candidateStateHash,
                  'served': servedNow || !appliedAgain,
                },
              })
              as Map<String, Object?>;
      if (verdict['state'] == 'rollback') {
        throw SyncIntegrityException(
          'ROLLBACK DETECTED: server seq $maxSeq < stored $previousSeq',
        );
      }
      if (verdict['state'] == 'mismatch') {
        throw SyncIntegrityException(
          'STATE MISMATCH at seq $maxSeq: ciphertext state changed',
        );
      }
    }

    final rowsToApply = <Map<String, Object?>>[];
    for (final item in verified) {
      final pullObj = item['object'] as PullObject;
      rowsToApply.add({
        'id': pullObj.id,
        'object_type': pullObj.objectType,
        'payload': item['payload'] as Uint8List,
        'owner_id': verifiedOwnerId(pullObj),
        'signer_id': pullObj.signatureUserId,
        'parent_ref': pullObj.parentRef,
        'target_user_id': pullObj.targetUserId,
        'version': pullObj.version,
        'commit_seq': pullObj.commitSeq,
        'is_deleted': pullObj.isDeleted,
        'payload_hash': pullObj.payloadHash,
        'client_signature': hexToBytes(pullObj.clientSignature!),
        'modified_at': pullObj.modifiedAt,
        'write_policy': pullObj.writePolicy,
        'access_level': pullObj.accessLevel,
      });
    }
    rowsToApply.addAll(heldBack);

    // data is the last page here: its max_token is the token of maxSeq.
    final maxToken = data['max_token'];
    // Review a159e97 (port of desktop 1cff856): a snapshot whose newest
    // commits were collected tombstones ends below the GC floor. Stored as
    // the cursor, every later pull asked from below the floor and got 410
    // for good. The cursor continues from the floor (nothing exists between
    // the two); the token stays anchored at the last commit seen.
    final floor = data['gc_floor_seq'];
    final cursor = nextCursorAfter(
      fullResync || fromZero || checkpoint == null ? 0 : lastSeq,
      maxSeq,
      floor,
      head,
    );
    var tokenSeq = maxSeq;
    String? token = maxToken is String && maxToken.isNotEmpty ? maxToken : null;
    if (!fullResync &&
        checkpoint != null &&
        maxSeq <= _commitTokenSeq(checkpoint)) {
      tokenSeq = _commitTokenSeq(checkpoint);
      token = checkpoint['commit_token'] as String?;
    }
    final encryptedCheckpoint = _encryptSyncCheckpoint(
      cursor,
      candidateStateHash,
      commitToken: token,
      commitTokenSeq: tokenSeq,
      teamLog: teamLogPin(teamLog?.team),
    );
    // Before the checkpoint that pins its head: a copy ahead of the pin is
    // checked again by the next pull, one behind it is fetched again.
    if (!identical(teamLog, _vault.teamLog)) {
      if (teamLog == null) {
        await _db.deleteSetting(teamLogRecordsSetting);
      } else {
        await _db.setSetting(
          teamLogRecordsSetting,
          jsonEncode(teamLog.records),
        );
      }
    }
    List<Map<String, dynamic>> conflictRows;
    if (fullResync) {
      await _db.replaceSnapshotAndCommitCheckpoint(
        objects: rowsToApply,
        kept: heldBack,
        seq: cursor,
        checkpointKey: _checkpointKey(),
        encryptedCheckpoint: encryptedCheckpoint,
      );
      conflictRows = const [];
    } else {
      conflictRows = await _db.applyPullAndCommitCheckpoint(
        objects: rowsToApply,
        seq: cursor,
        checkpointKey: _checkpointKey(),
        encryptedCheckpoint: encryptedCheckpoint,
        userId: _vault.userId,
      );
    }
    _vault.teamLog = teamLog;
    // INV-7: the copy fetched again ends the refusal; the team keys open now.
    if (_vault.teamLogRefusal != null && _vault.isUnlocked)
      await _vault.reloadData();
    // R1 (review C11): every key this pull's rows open is kept now; a later
    // pull or full resync may take the row that opens it.
    await _vault.keepAllOpenable();
    await noteRefusedCopies(await _db.database, refusedHeld, {
      for (final row in rowsToApply) row['id'] as String,
    }, fullResync: fullResync);
    final belowRefused = fullResync
        ? const <PullConflict>[]
        : (await belowRefusedConflictRows(
            await _db.database,
          )).map(PullConflict.fromMap).toList();
    // After the commit: a revived copy lost to a crash here is judged again.
    if (noWriteAccess.isEmpty) {
      await _db.deleteSetting(teamLogNoWriteAccessSetting);
    } else {
      await _db.setSetting(
        teamLogNoWriteAccessSetting,
        jsonEncode(noWriteAccess),
      );
    }
    if (heldForRetiredKey.isEmpty) {
      await _db.deleteSetting(retiredKeyHeldSetting);
    } else {
      await _db.setSetting(
        retiredKeyHeldSetting,
        jsonEncode(heldForRetiredKey),
      );
    }
    if (adoptKeyEpoch) {
      await _db.setSetting('key_epoch', serverKeyEpoch.toString());
    }
    final stillNotServed = await _noteNotServed(notServed, servedIds);
    if (conflictRows.isNotEmpty && _vault.isUnlocked) {
      // The keys this pull brought open both copies now: a question about
      // nothing the user typed ends here (VaultService._settleQuestions).
      await _vault.reloadData();
      final open = {
        for (final c in await _db.getSyncConflictShadows()) c['object_id'],
      };
      conflictRows = [
        for (final c in conflictRows)
          if (open.contains(c['id'])) c,
      ];
    }
    final conflicts = conflictRows.map(PullConflict.fromMap).toList();
    if (stillNotServed.isNotEmpty) {
      debugPrint(notServedWarning(stillNotServed.length));
    }
    // A folder deleted elsewhere that holds work this phone has not sent
    // comes back (the server refuses the work below a deleted folder).
    // Review c78fd19 (medium): the pull is committed by now; a revive that
    // fails is retried by the next pull and does not fail this one (it
    // failed every pull, with the rest of the pull's bookkeeping left out).
    if (_vault.isUnlocked) {
      try {
        await _vault.reviveFoldersOfUnsent();
      } catch (_) {
        // The item stays queued; the push reports it.
      }
    }
    if (equivocations.isNotEmpty) {
      debugPrint(equivocationWarning(equivocations));
    }
    return PullResult(
      newObjects: verified.length - conflicts.length,
      maxCommitSeq: maxSeq,
      conflicts: [...conflicts, ...belowRefused],
      equivocations: equivocations,
      heldForRetiredKey: {
        for (final MapEntry(key: id, value: obj) in heldForRetiredKey.entries)
          id: (obj['signature_user_id'] ?? obj['owner_id'] ?? '') as String,
      },
      notServed: stillNotServed,
    );
  }

  /// R12-N1: remembers what a list from 0 left out ([added]) until the
  /// server names it again ([served]) or it is deleted here; returns what is
  /// still held so.
  Future<List<String>> _noteNotServed(
    Set<String> added,
    Set<String> served,
  ) async {
    final before =
        (jsonDecode(await _db.getSetting(notServedSetting) ?? '[]') as List)
            .cast<String>();
    final live = {
      for (final row in await _db.getAllObjects())
        if (row['is_deleted'] != 1) row['id'] as String,
    };
    final now = ({
      ...before,
      ...added,
    }..removeAll(served)).where(live.contains).toList()..sort();
    if (now.isEmpty) {
      if (before.isNotEmpty) await _db.deleteSetting(notServedSetting);
    } else {
      await _db.setSetting(notServedSetting, jsonEncode(now));
    }
    return now;
  }

  /// obj, signer: whether the signature verifies under a signing key the
  /// log [team] named for [signerId] and has retired (#517, the desktop's
  /// log_retired_signing_keys).
  bool _signedByALogRetiredKey(
    TeamState? team,
    String signerId,
    Uint8List signature,
    Uint8List message,
  ) {
    if (team == null) return false;
    for (final MapEntry(key: pkHex, value: owner) in team.seenKeys.entries) {
      if (owner != signerId ||
          !TeamLog.signingKeyRetired(team, signerId, pkHex)) {
        continue;
      }
      // A key of the log that is no signing key verifies nothing (false);
      // what throws aborts the caller's check as an invalid signature.
      if (_crypto.verifyDetached(
        signature: signature,
        message: message,
        publicKey: hexToBytes(pkHex),
      )) {
        return true;
      }
    }
    return false;
  }

  /// #517: an audit record whose parent waits waits with it (the audit DAG
  /// refuses a record without its parents), as the desktop's
  /// _hold_audit_children.
  void _holdAuditChildren(
    List<Map<String, dynamic>> verified,
    Map<String, Map<String, dynamic>> held,
    Map<String, dynamic> served,
  ) {
    var moved = true;
    while (moved) {
      moved = false;
      for (final item in [...verified]) {
        final pullObj = item['object'] as PullObject;
        if (pullObj.objectType != 'audit' || pullObj.isDeleted != 0) continue;
        final record = parseCanonicalAuditRecord(
          pullObj.id,
          item['payload'] as Uint8List,
          pullObj.version,
        );
        if (record.parentIds.any(held.containsKey)) {
          held[pullObj.id] = Map<String, dynamic>.from(
            served[pullObj.id] as Map,
          );
          verified.remove(item);
          moved = true;
        }
      }
    }
  }

  /// The organisation's log at the pull's [head] (TL5, §6); a log that does
  /// not continue what this phone saw ([checkpoint]'s pin) aborts the pull.
  /// [judgeOnly] (review c02cc47 R17-L): the judgment without a write, as if
  /// the server refused a restore and a re-send of lost changes; nothing is
  /// posted to the log and nothing withdrawn here.
  Future<LocalTeamLog?> _syncTeamLog(
    Object? head,
    Map<String, dynamic>? checkpoint, {
    bool judgeOnly = false,
  }) async {
    // INV-7: conflicting pins are forgotten together, never followed; a
    // damaged copy (local_damaged) is fetched again below under its pins.
    final refused = _vault.teamLogRefusal;
    if (refused?.cause == 'anchor_conflict') {
      throw SyncIntegrityException('$refused', teamLog: refused);
    }
    try {
      return await syncTeamLog(
        log: TeamLog(_vault.verifyEd25519),
        head: head, // R17-R9s T4: no longer "no log" when it is no map
        local: _vault.teamLog,
        pin: checkpoint?['team_log'] as Map<String, dynamic>?,
        confirmedGenesis: await readConfirmedTeamGenesis(_vault.userId!),
        leftEarlierLog: (await readForgottenTeamGenesis(
          _vault.userId!,
        )).isNotEmpty,
        ownUserId: _vault.userId,
        ownKeys:
            _vault.signingPublicKey == null ||
                _vault.encryptionPublicKey == null
            ? null
            : [
                TeamLog.toHex(_vault.signingPublicKey!),
                TeamLog.toHex(_vault.encryptionPublicKey!),
              ],
        fetchPage: (since) async {
          final response = await _http.get(
            Uri.parse('$_serverUrl/api/team-log?since=$since'),
            headers: _authHeaders(),
          );
          _checkResponse(response, 'team log');
          final body = jsonDecode(response.body) as Map<String, dynamic>;
          return [
            for (final r in body['records'] as List? ?? const [])
              Map<String, dynamic>.from(r as Map),
          ];
        },
        // R9-E: put back what a server restored from a backup lost.
        restore: (records) async {
          if (judgeOnly) throw StateError('judged: no restore'); // as refused
          final response = await _http.post(
            Uri.parse('$_serverUrl/api/team-log/restore'),
            headers: _authHeaders(),
            body: jsonEncode({'records': records}),
          );
          // 409 (its head is not the one it announced: another device put
          // them back meanwhile, or a lie) throws too: the next pull compares again.
          _checkResponse(response, 'team log restore');
          return (jsonDecode(response.body) as Map<String, dynamic>)['head']
              as Map<String, dynamic>?;
        },
        // Judged: a fork with lost changes stays a mismatch (never a forget).
        remake: judgeOnly ? null : _teamLogRemake(),
        withdrawn: await _teamLogWithdrawn(),
        // Capability finding 505: what a fork it follows left behind.
        withdraw: judgeOnly ? (_) async {} : _withdrawTeamRecords,
        // Review 2 of d14-tl: what the user gave up ([followServerTeamLog]).
        givenUp: await _teamLogGivenUp(),
      );
    } on TeamLogMismatch catch (e) {
      throw SyncIntegrityException('$e', teamLog: e);
    }
  }

  /// Review 18c300f R16-M5: this account's team changes a server restore
  /// lost go out again, signed with the account's key, when the phone
  /// follows the fork (on 18c300f it waited for them for good).
  TeamLogRemake? _teamLogRemake() {
    if (_vault.signingSecretKey == null) return null;
    // R17-N9: lock() zeroes the key in place; a remake signed with the live
    // reference after a lock signed with zeros. The key is read at each
    // signature, under the lock generation the pull started with.
    final generation = _vault.lockGeneration;
    return TeamLogRemake(
      lostKeys: (keyIds) async {
        final lost = keyIds.toSet();
        // 200: the server's MAX_HELD_IDS.
        for (var i = 0; i < keyIds.length; i += 200) {
          final response = await _http.post(
            Uri.parse('$_serverUrl/api/objects/held'),
            headers: _authHeaders(),
            body: jsonEncode({'ids': keyIds.skip(i).take(200).toList()}),
          );
          _checkResponse(response, 'objects held');
          for (final obj in jsonDecode(response.body)['objects'] as List) {
            lost.remove(obj['id']);
          }
        }
        return lost;
      },
      sign: (body) {
        final secret = _vault.signingSecretKey;
        if (secret == null || _vault.lockGeneration != generation) {
          throw const VaultLockedMeanwhile();
        }
        return TeamLog.signRecord(
          body,
          (m) => _crypto.signChallenge(m, secret),
        );
      },
      append: (records) async {
        final response = await _http.post(
          Uri.parse('$_serverUrl/api/team-log'),
          headers: _authHeaders(),
          body: jsonEncode({'records': records}),
        );
        if (response.statusCode == 409) {
          // The head moved: the request is refused, not the records - another
          // device of this account may have put the same ones in the log
          // (desktop: _note_not_taken). The phone still holds the changes.
          return RemakeOutcome.moved;
        }
        // R17-N9: only the log's own refusal (400 team_log_refused, as the
        // desktop's _refusal_from_server) sets them aside. Any other answer
        // (401, 429, 5xx) throws: the phone keeps them and makes them again
        // at the next pull; a 401 signs in again (sync).
        if (response.statusCode == 400 &&
            _errorCode(response) == 'team_log_refused') {
          // Taken by none: a server that keeps them is not followed (R16-H1).
          await _withdrawTeamRecords([
            for (final r in records) TeamLog.recordHash(r),
          ]);
          return RemakeOutcome.refused;
        }
        _checkResponse(response, 'team log');
        // One withdrawn on a 409 and made the same again is taken now
        // (deep stateful run on c6d3dff, SM6).
        await _unwithdrawTeamRecords([
          for (final r in records) TeamLog.recordHash(r),
        ]);
        return RemakeOutcome.taken;
      },
      // As the desktop's set-aside queue: kept, with why.
      setAside: (changes, reason) async {
        final stored = await _db.getSetting(teamLogSetAsideSetting);
        await _db.setSetting(
          teamLogSetAsideSetting,
          jsonEncode([
            if (stored != null) ...jsonDecode(stored) as List,
            for (final change in changes)
              {
                'type': change['type'],
                'data': change['data'],
                'reason': reason,
              },
          ]),
        );
      },
    );
  }

  static const teamLogSetAsideSetting = 'team_log_set_aside';
  static const teamLogWithdrawnSetting = 'team_log_withdrawn';
  static const teamLogGivenUpSetting = 'team_log_given_up';

  @visibleForTesting
  TeamLogRemake? teamLogRemakeForTest() => _teamLogRemake();

  /// R17-N9: this account's team changes the log or the server no longer
  /// took (type, data, reason); settings show them (nothing read them).
  Future<List<Map<String, dynamic>>> teamChangesSetAside() async {
    final stored = await _db.getSetting(teamLogSetAsideSetting);
    if (stored == null) return const [];
    return [
      for (final item in jsonDecode(stored) as List)
        Map<String, dynamic>.from(item as Map),
    ];
  }

  /// Hashes of the records this phone sent and the server did not take, and
  /// of this account's records a fork it followed went on without.
  Future<Set<String>> _teamLogWithdrawn() async {
    final stored = await _db.getSetting(teamLogWithdrawnSetting);
    return stored == null
        ? {}
        : {...(jsonDecode(stored) as List).cast<String>()};
  }

  /// Review 2 of d14-tl: hashes of other accounts' lost records the user gave
  /// up ([followServerTeamLog]); the core follows a fork without them.
  Future<Set<String>> _teamLogGivenUp() async {
    final stored = await _db.getSetting(teamLogGivenUpSetting);
    return stored == null
        ? {}
        : {...(jsonDecode(stored) as List).cast<String>()};
  }

  Future<void> _withdrawTeamRecords(List<String> hashes) async {
    await _db.setSetting(
      teamLogWithdrawnSetting,
      jsonEncode(({...await _teamLogWithdrawn(), ...hashes}.toList()..sort())),
    );
  }

  Future<void> _unwithdrawTeamRecords(List<String> hashes) async {
    final withdrawn = await _teamLogWithdrawn();
    if (!hashes.any(withdrawn.contains)) return;
    await _db.setSetting(
      teamLogWithdrawnSetting,
      jsonEncode((withdrawn.difference(hashes.toSet()).toList()..sort())),
    );
  }

  /// Why this phone refuses the server's team log now (the pull's own
  /// judgment), or null: it follows it. INV-8: forgetting the pin asks this;
  /// INV-7: settings offer the forget only where [TeamLogMismatch.offersForget].
  /// Review c02cc47 R17-L: opening Settings only asks; it writes nothing.
  Future<TeamLogMismatch?> teamLogRefusal() =>
      _exclusive(() => _teamLogRefusal(judgeOnly: true));

  /// Review 9 Q5: Settings and the forget asked with the session's token
  /// only; once it was revoked (a rotation elsewhere) every ask failed with
  /// 401, nothing was judged and the forget never went on. They sign in
  /// again as the sync does.
  Future<TeamLogMismatch?> _teamLogRefusal({bool judgeOnly = false}) =>
      _signedIn(() => _teamLogRefusalOnce(judgeOnly: judgeOnly));

  Future<TeamLogMismatch?> _teamLogRefusalOnce({bool judgeOnly = false}) async {
    final response = await _http.get(
      Uri.parse(
        '$_serverUrl/api/team-log?since=${_vault.teamLog?.team.headSeq ?? -1}',
      ),
      headers: _authHeaders(),
    );
    _checkResponse(response, 'team log');
    final head = (jsonDecode(response.body) as Map<String, dynamic>)['head'];
    try {
      await _syncTeamLog(
        head,
        await _loadSyncCheckpoint(),
        judgeOnly: judgeOnly,
      );
    } on SyncIntegrityException catch (e) {
      if (e.teamLog != null) return e.teamLog;
      rethrow;
    }
    return null;
  }

  /// Review 2 of d14-tl (desktop: 'sezam team-log follow-server'): while the
  /// server's log is refused for a lost change of another account its author
  /// may never make again, the admins at its head and what following it gives
  /// up; null otherwise. Opening Settings only asks; it writes nothing.
  Future<TeamLogFollowServer?> teamLogFollowServer() =>
      _exclusive(() => _signedIn(_teamLogFollowServerOnce));

  Future<TeamLogFollowServer?> _teamLogFollowServerOnce([
    TeamLogMismatch? judged,
  ]) async {
    final refusal = judged ?? await _teamLogRefusalOnce(judgeOnly: true);
    final local = _vault.teamLog;
    if (refusal == null ||
        !refusal.detail.contains(forkAuthorRemakes) ||
        local == null) {
      return null;
    }
    final first = await _http.get(
      Uri.parse('$_serverUrl/api/team-log?since=-1'),
      headers: _authHeaders(),
    );
    _checkResponse(first, 'team log');
    final body = jsonDecode(first.body) as Map<String, dynamic>;
    final headSeq = (body['head'] as Map?)?['seq'];
    if (headSeq is! int) return null;
    final served = [
      for (final r in body['records'] as List? ?? const [])
        Map<String, dynamic>.from(r as Map),
    ];
    for (
      var page = 1;
      page < teamLogPages && served.length <= headSeq;
      page++
    ) {
      final response = await _http.get(
        Uri.parse('$_serverUrl/api/team-log?since=${served.length - 1}'),
        headers: _authHeaders(),
      );
      _checkResponse(response, 'team log');
      final got = [
        for (final r
            in (jsonDecode(response.body) as Map)['records'] as List? ??
                const [])
          Map<String, dynamic>.from(r as Map),
      ];
      if (got.isEmpty) break;
      served.addAll(got);
    }
    return teamLogFollowServerPlan(
      TeamLog(_vault.verifyEd25519),
      local.records,
      served.take(headSeq + 1).toList(),
      _vault.userId,
    );
  }

  /// Settings' "Nasledovať denník servera": only while the server's log is
  /// refused for a lost change of another account, and only with
  /// [fingerprint] of an admin at its head as that admin's own device shows
  /// it, the lost records of other accounts not on the server's side are
  /// given up; the next sync follows without them. Own lost changes are made
  /// again, every other refusal stands. R16-H1: the phone cannot tell a
  /// hand-over the server kept from one made; the fingerprint guards only
  /// against a substituted key, asking the author out of band is the user's.
  /// Returns the hashes given up.
  Future<List<String>> followServerTeamLog(String fingerprint) => _exclusive(
    () => _signedIn(() async {
      final refusal = await _teamLogRefusalOnce(judgeOnly: true);
      if (refusal == null) return const <String>[];
      final plan = await _teamLogFollowServerOnce(refusal);
      if (plan == null) {
        throw StateError(
          "The server's team log is not refused for a change of another "
          'account that could be given up; nothing was given up: $refusal',
        );
      }
      final given = fingerprint.toLowerCase().replaceAll(
        RegExp('[^0-9a-f]'),
        '',
      );
      if (!plan.admins.any((admin) => admin.$2 == given)) {
        throw StateError(
          "The fingerprint is not the one of an admin at the server's "
          "head (${plan.admins.map((a) => '${a.$1} (${a.$2})').join(', ')}); "
          "compare it with the one that admin's device shows. Nothing was "
          'given up.',
        );
      }
      await _db.setSetting(
        teamLogGivenUpSetting,
        jsonEncode(
          ({...await _teamLogGivenUp(), ...plan.giveUp}.toList()..sort()),
        ),
      );
      debugPrint(
        'Gave up ${plan.giveUp.length} lost team change(s) of other '
        "accounts; following the server's team log",
      );
      return plan.giveUp;
    }),
  );

  /// Fetch the team log before an unlock when the cached copy is missing or
  /// does not verify ([verifiedTeamLogCopy]), under every pin this phone
  /// holds: the confirmed genesis and the head its checkpoint saw. INV-7:
  /// before, a checkpoint that pinned a log made a lost or damaged copy a
  /// mismatch with no way out, every unlock failed on it; the pins, not the
  /// copy, refuse a server that went back, forked or changed its genesis.
  /// Review 8595ec1 #6: a phone that last pulled before the log was founded
  /// has a checkpoint without a pin, and taking an anchor password over must
  /// bring the log. Review c78fd19 #4: [kek] is the KEK the unlock about to
  /// run derived; without one the checkpoint is not read and the unlock decides.
  Future<void> prepareInitialTeamLog(
    String userId, {
    Uint8List? kek,
  }) => _exclusive(() async {
    final String? genesis;
    try {
      genesis = await readConfirmedTeamGenesis(userId);
    } on TeamLogMismatch {
      // Capability run 412: a pin that cannot be read holds nothing to fetch
      // under; the unlock opens and refuses the team (local_damaged).
      return;
    }
    if (_vault.teamLog != null) return;
    Map<String, dynamic>? pin;
    if (await _db.getSyncState(_checkpointKey(userId)) != null) {
      final key = kek ?? _vault.currentKek;
      if (key == null) return;
      final checkpoint = await _loadSyncCheckpoint(kek: key, userId: userId);
      pin = checkpoint?['team_log'] as Map<String, dynamic>?;
    }
    if (genesis == null && pin == null) return;
    try {
      verifiedTeamLogCopy(
        await _db.getSetting(teamLogRecordsSetting),
        genesis,
        [?pin],
        _vault.verifyEd25519,
      );
      return;
    } catch (_) {
      // Missing or not verified: fetched again below under the same pins.
    }
    Future<Map<String, dynamic>> page(int since) async {
      final response = await _http.get(
        Uri.parse('$_serverUrl/api/team-log?since=$since'),
        headers: _authHeaders(),
      );
      _checkResponse(response, 'initial team log');
      return jsonDecode(response.body) as Map<String, dynamic>;
    }

    final first = await page(-1);
    final verified = await syncTeamLog(
      log: TeamLog(_vault.verifyEd25519),
      head: first['head'],
      local: null,
      pin: pin,
      confirmedGenesis: genesis,
      withdrawn: await _teamLogWithdrawn(),
      fetchPage: (since) async {
        final body = since == -1 ? first : await page(since);
        return [
          for (final r in body['records'] as List)
            Map<String, dynamic>.from(r as Map),
        ];
      },
    );
    await _db.setSetting(teamLogRecordsSetting, jsonEncode(verified!.records));
  });

  /// Every genesis this phone holds on to: its confirmed pin, its copy of
  /// the log, the head its checkpoint pins.
  Future<List<String>> pinnedTeamGenesis() => _exclusive(_pinnedTeamGenesis);

  Future<List<String>> _pinnedTeamGenesis() async {
    final userId = _vault.userId;
    if (userId == null || _vault.currentKek == null)
      throw StateError('Vault must be unlocked');
    final pin =
        (await _loadSyncCheckpoint())?['team_log'] as Map<String, dynamic>?;
    // Unreadable trust records are no pin to type (run 412); an unreadable
    // list of left hashes hides nothing.
    Future<T?> readable<T>(Future<T> Function(String) read) async {
      try {
        return await read(userId);
      } on TeamLogMismatch {
        return null;
      }
    }

    final forgotten =
        await readable(readForgottenTeamGenesis) ?? const <String>[];
    final anchor = await _storedKeypairAnchor(userId);
    return ({
      if (anchor != null && !forgotten.contains(anchor)) anchor,
      ?await readable(readAccountTeamGenesis),
      ?await readable(readConfirmedTeamGenesis),
      ?_vault.teamLog?.team.genesisHash,
      ?pin?['genesis_hash'] as String?,
    }.toList()..sort());
  }

  /// The genesis the keypair stored on this phone is anchored to, if any.
  Future<String?> _storedKeypairAnchor(String userId) async {
    const storage = FlutterSecureStorage(
      aOptions: AndroidOptions(encryptedSharedPreferences: true),
      iOptions: IOSOptions(
        accessibility: KeychainAccessibility.first_unlock_this_device,
      ),
    );
    if (await storage.read(key: 'sezam_user_object_id') != userId) return null;
    final local = await storage.read(key: 'sezam_encrypted_keypair');
    if (local == null || local.isEmpty) return null;
    final account = _crypto.openAccountKeypair(
      hexToBytes(local),
      _vault.currentKek!,
      userId,
    );
    _crypto.zeroize(account.keypairData);
    return account.confirmedGenesis;
  }

  /// Review c78fd19 (medium): leave a team log the server lost for good
  /// (moved, reseeded, no restore), which otherwise left the phone with TEAM
  /// LOG MISMATCH for good. [typed] is the pinned genesis, at least its first
  /// [forgetPinMinChars] characters. The phone drops its pin, its copy and its
  /// checkpoint's head, and the next pull follows the server's log as a new
  /// one, trusted only once its founder is confirmed again. Returns the
  /// genesis hashes left.
  ///
  /// The team's unsent changes cannot reach the lost log: refused with
  /// [UnsentChangesBlockForget] unless [discardUnsent] (review 8bc70f7 M2: the
  /// phone had no way out). Then they are exported ([latestUnsentExport]),
  /// dropped, and the next sync asks for a full resync, which puts the
  /// server's copy back in place of the edits.
  ///
  /// INV-8: [password] must open the unlocked vault ([passwordOpensVault]),
  /// before anything else ([WrongPasswordRefusesForget]).
  Future<List<String>> forgetTeamLogPin(
    String typed, {
    required String password,
    bool discardUnsent = false,
  }) => _exclusive(() async {
    if (!await passwordOpensVault(password)) {
      throw const WrongPasswordRefusesForget();
    }
    final userId = _vault.userId!;
    final pins = await _pinnedTeamGenesis();
    if (pins.isEmpty)
      throw StateError('This phone pins no team log; nothing to forget.');
    // INV-7: conflicting pins (anchor_conflict: the account keys name another
    // log than this phone holds) are left together, each one typed.
    final parts = typed
        .replaceAll(',', ' ')
        .toLowerCase()
        .split(RegExp(r'\s+'))
        .where((p) => p.isNotEmpty)
        .toList();
    if (parts.isEmpty ||
        parts.any((part) => part.length < forgetPinMinChars) ||
        !pins.every((pin) => parts.any(pin.startsWith)) ||
        !parts.every((part) => pins.any((pin) => pin.startsWith(part)))) {
      throw FormatException(
        'Type the pinned genesis, every one (at least its first $forgetPinMinChars '
        'characters), to forget it: ${pins.join(', ')}',
      );
    }
    // INV-8: only a log this phone refuses as lost now (teamLogMismatchForget),
    // never a fork; asked before any unsent change is dropped.
    // R17-L: asked first without a write; the pull's own judgment (a restore
    // the server takes makes the log not lost) only once the forget goes on.
    final judged = await _teamLogRefusal(judgeOnly: true);
    if (judged == null || !judged.offersForget) throw TeamLogNotLost(judged);
    // What is this account's alone never waited for that log: it stays, and
    // the next sync sends it, or ends what went out while no pull came.
    final private = await _vault.sendableWhileRefused();
    Future<List<Map<String, dynamic>>> theTeams() async => [
      for (final row in await _db.getDirtyObjects())
        if (!private(row)) row,
    ];
    final unsent = (await theTeams()).length;
    if (unsent > 0 && !discardUnsent) throw UnsentChangesBlockForget(unsent);
    final refusal = await _teamLogRefusal();
    if (refusal == null || !refusal.offersForget) throw TeamLogNotLost(refusal);
    // Only what the file holds is dropped: an edit saved meanwhile stays queued.
    final exported = unsent > 0
        ? await _exportDirtyObjects(rows: await theTeams())
        : null;
    final dropped = [
      for (final o in exported?.objects ?? const <Map<String, dynamic>>[])
        o['id'] as String,
    ];
    final checkpoint = await _loadSyncCheckpoint();
    // R1 (review C11): what the mirror opens now is kept before the pin goes.
    // The log is refused here (only a lost one is forgotten), so that is only
    // keys it does not name; its team keys were kept by the pulls while it
    // was trusted, and nothing kept is dropped (D4: bound to the log, they
    // open nothing without it).
    await _vault.keepAllOpenable();
    // Left first: a crash below never takes it back from the account bundle.
    await forgetConfirmedTeamGenesis(userId, pins);
    await _db.leaveTeamLog(
      recordsSetting: teamLogRecordsSetting,
      checkpointKey: _checkpointKey(),
      encryptedCheckpoint: checkpoint == null
          ? null
          : _encryptSyncCheckpoint(
              checkpoint['last_sync_seq'] as int,
              checkpoint['state_hash'] as String,
              commitToken: checkpoint['commit_token'] as String?,
              commitTokenSeq: _commitTokenSeq(checkpoint),
            ),
      dropWrites: dropped,
      resyncSetting: forgottenLogResyncSetting,
    );
    _vault.teamLog = null;
    await _vault.reloadData();
    return pins;
  });

  /// Full sync cycle: push dirty, then pull new.
  Future<SyncResult> sync() => _exclusive(_sync);

  Future<SyncResult> _sync() => _signedIn(_syncOnce);

  /// Review d615826: an identity rotation or password change elsewhere
  /// revokes this session's token. Every sync failed with 401 and nothing
  /// signed in again, so the phone never learned of the rotation and its
  /// unsent changes never went out. Signing in again reports it
  /// (KeyEpochStaleException) or gives a fresh session.
  Future<T> _signedIn<T>(Future<T> Function() call) async {
    try {
      return await call();
    } on SyncException catch (e) {
      if (e.statusCode != 401 || !await _signInAgain()) rethrow;
      return call();
    }
  }

  Future<bool> _signInAgain() async {
    final signingKey = _vault.signingSecretKey;
    final prefs = await SharedPreferences.getInstance();
    final username = prefs.getString(usernamePrefKey);
    if (signingKey == null || username == null || username.isEmpty) {
      return false;
    }
    _token = null;
    await authenticate(username: username, signingSecretKey: signingKey);
    return true;
  }

  Future<SyncResult> _syncOnce() async {
    PushResult pushResult;
    // INV-7: a damaged copy holds the team's rows back; the pull fetches it
    // again first so they go too. That fetch failing never holds the personal
    // tree's back: the push sends them, the pull below fetches again (and throws).
    if (_vault.teamLogRefusal?.cause == 'local_damaged') {
      try {
        _toTell(await pull());
      } on Exception {
        // Reported by the pull after the push.
      }
    }
    try {
      pushResult = await push();
    } on KeyEpochStaleException {
      // Review d615826: the push still carries the epoch this phone had; the
      // server's moved (a change taken over, or a restore took it back).
      // With the server's key material here the pull takes its epoch over
      // first, and the unsent changes go out under it; without it, it throws.
      _toTell(await pull());
      pushResult = await push();
    }
    // The push closed with a pull, unless it had nothing to send or that pull
    // failed: this one throws what is wrong then.
    _toTell(pushResult.pulled ?? await _pull(fullResync: false));
    final pulled = _told()!;

    // If we pulled new data, reload decrypted cache in vault_service
    if (pulled.newObjects > 0 && _vault.isUnlocked) {
      await _vault.reloadData();
    }

    return SyncResult(
      push: pushResult,
      pull: PullResult(
        newObjects: pulled.newObjects,
        maxCommitSeq: pulled.maxCommitSeq,
        // Every question that is open, not only the new ones: a change with
        // one is not sent until the user chose.
        conflicts: [
          for (final c in await _db.getSyncConflicts()) PullConflict.fromMap(c),
        ],
        equivocations: pulled.equivocations,
        heldForRetiredKey: pulled.heldForRetiredKey,
        notServed: pulled.notServed,
      ),
    );
  }

  // ── Helpers ──

  Map<String, String> _headers() => {
    'Content-Type': 'application/json',
    'Accept': 'application/json',
  };

  Map<String, String> _authHeaders() => {
    ..._headers(),
    'Authorization': 'Bearer $_token',
  };

  void _ensureConfigured() {
    if (!isConfigured) {
      throw StateError('Server not configured. Call configure() first.');
    }
  }

  void _ensureAuthenticated() {
    _ensureConfigured();
    if (!isAuthenticated) {
      throw StateError('Not authenticated. Call authenticate() first.');
    }
  }

  void _checkResponse(http.Response response, String operation) {
    if (response.statusCode >= 200 && response.statusCode < 300) return;

    String message;
    try {
      final body = jsonDecode(response.body);
      message = body['detail']?.toString() ?? response.body;
    } catch (_) {
      message = response.body;
    }
    if (_errorCode(response) == teamLogRequiredCode) {
      message = teamLogRequiredAdvice;
    }

    throw SyncException(
      operation: operation,
      statusCode: response.statusCode,
      message: message,
      code: _errorCode(response),
    );
  }

  /// The machine-readable `code` of a server error answer (server/app/errors.py).
  String? _errorCode(http.Response response) {
    try {
      final body = jsonDecode(response.body);
      return body is Map && body['code'] is String
          ? body['code'] as String
          : null;
    } on FormatException {
      return null;
    }
  }

  /// Set the token directly (for restoring sessions).
  void setToken(String token) {
    _token = token;
  }

  /// Forget the token locally, without telling any server.
  void clearToken() {
    _token = null;
  }

  // ── Bootstrap & Registration ──

  /// Check if the server needs initial admin setup.
  /// GET /api/bootstrap-status -> {needs_setup: bool}
  Future<Map<String, dynamic>> bootstrapStatus() async {
    _ensureConfigured();

    final response = await _http.get(
      Uri.parse('$_serverUrl/api/bootstrap-status'),
      headers: _headers(),
    );
    _checkResponse(response, 'bootstrapStatus');
    return jsonDecode(response.body) as Map<String, dynamic>;
  }

  /// Bootstrap the server — create first admin user.
  /// POST /api/bootstrap {username, signing_pk, encryption_pk}
  /// -> {user_id, token}
  Future<Map<String, dynamic>> bootstrap({
    required String username,
    required String signingPkHex,
    required String encryptionPkHex,
  }) async {
    _ensureConfigured();

    final response = await _http.post(
      Uri.parse('$_serverUrl/api/bootstrap'),
      headers: _headers(),
      body: jsonEncode({
        'username': username,
        'signing_pk': signingPkHex,
        'encryption_pk': encryptionPkHex,
      }),
    );
    _checkResponse(response, 'bootstrap');

    final data = jsonDecode(response.body) as Map<String, dynamic>;
    _token = data['token'] as String;
    return data;
  }

  /// Register a new user via invitation token.
  /// POST /api/users/register {invitation_token, username, signing_pk, encryption_pk}
  /// -> {user_id, token}
  Future<Map<String, dynamic>> register({
    required String invitationToken,
    required String username,
    required String signingPkHex,
    required String encryptionPkHex,
  }) async {
    _ensureConfigured();

    final response = await _http.post(
      Uri.parse('$_serverUrl/api/users/register'),
      headers: _headers(),
      body: jsonEncode({
        'invitation_token': invitationToken,
        'username': username,
        'signing_pk': signingPkHex,
        'encryption_pk': encryptionPkHex,
      }),
    );
    _checkResponse(response, 'register');

    final data = jsonDecode(response.body) as Map<String, dynamic>;
    _token = data['token'] as String;
    return data;
  }

  /// Upload encrypted keypair to server.
  /// PUT /api/me/keypair {encrypted_keypair, argon2_salt, auth_salt, auth_proof}
  Future<void> uploadKeypair({
    required String encryptedKeypairHex,
    required String argon2SaltHex,
    required String authSaltHex,
    required String authProofHex,
    required Map<String, int> argon2Params,
    ({String username, Uint8List signingSecretKey})? signedBy,
  }) async {
    _ensureConfigured();
    if (_token == null) {
      throw StateError(
        'Not authenticated. Call authenticate() or bootstrap() first.',
      );
    }

    final body = <String, dynamic>{
      'encrypted_keypair': encryptedKeypairHex,
      'argon2_salt': argon2SaltHex,
      'auth_salt': authSaltHex,
      'auth_proof': authProofHex,
      // Per-account KDF params: other clients derive the same KEK.
      'argon2_params': argon2Params,
    };
    if (signedBy != null) {
      // A full session (not the onboarding one) uploads the first key
      // material only with a fresh challenge signed by the account.
      final challengeResp = await _http.post(
        Uri.parse('$_serverUrl/api/auth/challenge'),
        headers: _headers(),
        body: jsonEncode({'username': signedBy.username}),
      );
      _checkResponse(challengeResp, 'challenge');
      final challenge =
          (jsonDecode(challengeResp.body) as Map<String, dynamic>)['challenge']
              as String;
      body['challenge'] = challenge;
      body['signature'] = bytesToHex(
        _crypto.signAuthChallenge(
          hexToBytes(challenge),
          signedBy.signingSecretKey,
        ),
      );
    }
    final response = await _http.put(
      Uri.parse('$_serverUrl/api/me/keypair'),
      headers: _authHeaders(),
      body: jsonEncode(body),
    );
    _checkResponse(response, 'uploadKeypair');
    if (signedBy != null) {
      // Older sessions are revoked with this upload.
      final token =
          (jsonDecode(response.body) as Map<String, dynamic>)['token'];
      if (token is String && token.isNotEmpty) _token = token;
    }
  }

  /// Check user status (for approval polling).
  /// Uses challenge-response — if auth succeeds, user is active.
  /// Returns true if user can authenticate (is active).
  Future<bool> checkUserActive({
    required String username,
    required Uint8List signingSecretKey,
  }) async {
    try {
      await authenticate(
        username: username,
        signingSecretKey: signingSecretKey,
      );
      return true;
    } on SyncException catch (e) {
      if (e.statusCode == 401 || e.statusCode == 403) {
        return false;
      }
      rethrow;
    }
  }
}

// ── Result types ──

class PushResult {
  final int accepted;
  final int conflicts;

  /// What stays here, each with the reason.
  final List<String> errors;

  /// What the pulls of this push brought and have to tell; null without one
  /// (nothing was sent and nothing waits) and when the last one failed
  /// ([notConfirmed]): the next pull tells it then.
  final PullResult? pulled;

  /// Why the pull that closes the push failed; the push itself did not. What
  /// was sent stays marked unsent until a pull has brought it.
  final Object? notConfirmed;

  const PushResult({
    required this.accepted,
    required this.conflicts,
    required this.errors,
    this.pulled,
    this.notConfirmed,
  });
}

class PullConflict {
  final String id;
  final String objectType;
  final int localVersion;
  final int serverVersion;

  /// web-p7 review 2 B1: the folder above whose server copy the pulls
  /// refused ('Keep my changes' puts it back where this phone holds it).
  final String? belowRefusedFolder;

  /// web-p7 review 3 B3: the server's copy of this object is one the pulls
  /// refused ('Keep my changes' replaces it with this phone's change).
  final bool serverCopyRefused;

  const PullConflict({
    required this.id,
    required this.objectType,
    required this.localVersion,
    required this.serverVersion,
    this.belowRefusedFolder,
    this.serverCopyRefused = false,
  });

  factory PullConflict.fromMap(Map<String, dynamic> value) => PullConflict(
    id: (value['id'] ?? value['object_id']) as String,
    objectType: value['object_type'] as String,
    localVersion: value['local_version'] as int,
    serverVersion: value['server_version'] as int,
    belowRefusedFolder: value['below_refused_folder'] as String?,
    serverCopyRefused: value['server_copy_refused'] == true,
  );
}

/// #517: what a key the team log retired signed, held back and judged
/// again on every pull (id → the served object).
const retiredKeyHeldSetting = 'held_for_retired_key';

/// #517: told to the user as on the desktop (sync_common) and the web.
String retiredKeyHeldWarning(Map<String, String> held) =>
    '${held.length} change(s) signed by a key the team log retired '
    '(${({...held.values}.toList()..sort()).join(', ')}) are held back until '
    'that account syncs the device that changed its key; the rest of the '
    'pull came in. If no device of that account changed its key, the server '
    'may be lying: the changes stay out.';

/// R12-N1: folders and items a list from 0 (after a 410) left out; kept.
const notServedSetting = 'not_in_servers_full_list';

/// R12-N1: told to the user as on the desktop ('sezam status').
String notServedWarning(int count) =>
    '$count object(s) this phone holds were not in the server\'s full list '
    '(after it said it dropped old history); they stay here. Deleted on '
    'another device meanwhile: delete them here too. If not, the server may '
    'have lost or withheld them.';

class PullResult {
  final int newObjects;
  final int maxCommitSeq;
  final List<PullConflict> conflicts;

  /// Ids the server served at a version held with other signed content
  /// (equivocationWarning tells the user, as the desktop and the web do).
  final List<String> equivocations;

  /// #517: held back, signed by a key the log retired (id → signer).
  final Map<String, String> heldForRetiredKey;

  /// R12-N1: kept, though the server's list from 0 left them out.
  final List<String> notServed;

  const PullResult({
    required this.newObjects,
    required this.maxCommitSeq,
    required this.conflicts,
    this.equivocations = const [],
    this.heldForRetiredKey = const {},
    this.notServed = const [],
  });
}

class SyncResult {
  final PushResult push;
  final PullResult pull;

  const SyncResult({required this.push, required this.pull});
}

class FullResyncResult {
  final PullResult pull;
  final int dirtyCount;
  final String? dirtyExportPath;

  const FullResyncResult({
    required this.pull,
    required this.dirtyCount,
    required this.dirtyExportPath,
  });
}

class SyncIntegrityException implements Exception {
  final String message;

  /// The team log refusal this stands for (its cause decides the offer, INV-7).
  final TeamLogMismatch? teamLog;

  const SyncIntegrityException(this.message, {this.teamLog});

  @override
  String toString() => 'SyncIntegrityException: $message';
}

/// The server's key_epoch moved on (password changed on another device) and
/// this session's KEK is the previous one: take the change over with the
/// current password (AuthService.adoptPasswordChangedElsewhere).
/// No answer the server stands by: the network, or a proxy's 5xx.
bool isNoAnswer(Object e) =>
    e is SyncException && e.statusCode >= 500 ||
    e is IOException ||
    e is http.ClientException ||
    e is TimeoutException ||
    e is FormatException;

/// The answer to a new password never came. This phone changed nothing.
class KeyChangeNotConfirmed implements Exception {
  const KeyChangeNotConfirmed();

  @override
  String toString() =>
      "Not confirmed, checking: the server's answer did not arrive. The "
      'current password still opens this phone. If the server took the change, '
      'the next sync asks for the new password; if not, the current one stays.';
}

class KeyEpochStaleException extends SyncIntegrityException {
  final int? serverKeyEpoch;

  const KeyEpochStaleException([this.serverKeyEpoch])
    : super(
        'The password was changed on another device; enter the current '
        'password to continue syncing',
      );
}

class FullResyncRequiredException extends SyncIntegrityException {
  const FullResyncRequiredException(super.message);
}

/// Server head seen behind this device's checkpoint (review d150605 #5).
const serverRollbackSetting = 'server_rollback_head';

/// Set when forgetting the team log dropped unsent changes (review 8bc70f7 M2).
const forgottenLogResyncSetting = 'forgotten_log_resync';

/// A write to an object whose delete tombstone the server collected
/// (server/app/errors.py COLLECTED_OBJECT).
const collectedObjectCode = 'collected_object';

/// S6 (R11-P1-9): with other accounts and no team log the server takes nobody
/// as the admin; what the phone tells the admin then.
const teamLogRequiredCode = 'team_log_required';
const teamLogRequiredAdvice =
    'The organisation has no team log yet, and next to its other accounts the '
    'server takes nobody as the admin without one. The admin starts it in the '
    "desktop app (Team → Start Team Log, or 'sezam team-log init'); this "
    'change waits until then.';

/// Forgetting the team log waits for these unsent changes, or drops them.
class UnsentChangesBlockForget implements Exception {
  const UnsentChangesBlockForget(this.count);
  final int count;

  @override
  String toString() =>
      'This phone holds $count unsent changes the lost team log no longer takes.';
}

/// INV-8 (review e443cbc): the forget, and the drop of unsent changes with
/// it, only with the account password (as on desktop and web).
class WrongPasswordRefusesForget implements Exception {
  const WrongPasswordRefusesForget();

  @override
  String toString() =>
      'Nesprávne heslo účtu. Nič nebolo zabudnuté ani zahodené.';
}

/// INV-8: the server's team log is not lost (this phone follows it, or it
/// lies: a fork, a log going back), so the pin is not forgotten.
class TeamLogNotLost implements Exception {
  const TeamLogNotLost(this.refusal);
  final TeamLogMismatch? refusal;

  @override
  String toString() =>
      'Tímový denník na serveri nie je stratený, preto sa nezabúda '
      '(len denník stratený natrvalo, nikdy fork či návrat späť): ${refusal ?? 'telefón ho nasleduje'}';
}

class TofuKeyChangeException extends SyncIntegrityException {
  final String userId;
  final String oldFingerprint;
  final String newFingerprint;
  final Uint8List signingPk;
  final Uint8List encryptionPk;

  TofuKeyChangeException({
    required this.userId,
    required this.oldFingerprint,
    required this.newFingerprint,
    required this.signingPk,
    required this.encryptionPk,
  }) : super('TOFU key change for $userId: $oldFingerprint -> $newFingerprint');
}

class SyncException implements Exception {
  final String operation;
  final int statusCode;
  final String message;

  /// The server's machine-readable word for it (server/app/errors.py).
  final String? code;

  const SyncException({
    required this.operation,
    required this.statusCode,
    required this.message,
    this.code,
  });

  @override
  String toString() => 'SyncException($operation, $statusCode): $message';
}

/// Review 4acfdde R11 (low): another account took the name a rejoin asked
/// for (registered after the backup the server was restored from).
class UsernameTakenException extends SyncException {
  final String username;

  const UsernameTakenException(this.username)
    : super(
        operation: 'rejoin',
        statusCode: 409,
        message: 'username taken: $username',
      );
}

/// Review 8595ec1 #1: the server refuses the login of an account the team
/// log names as a current member with this phone's keys. A server restored
/// from a backup older than the account: AuthService.rejoinServer brings it
/// back under its id. Plan WP0b (R13 deep tldk1, the desktop's
/// AccountLostOnServer): a member an admin removed while this phone held an
/// older copy of the log meets the same refusal, so the removal comes first.
class AccountLostOnServerException extends SyncException {
  const AccountLostOnServerException()
    : super(
        operation: 'verify',
        statusCode: 401,
        message:
            "The server refuses this account's sign-in although this phone's "
            'copy of the team log names it as a member with its keys. If you '
            'were removed from the team, nothing syncs any more: export your '
            'own items. Only if the server was restored from a backup older '
            'than the account (your admin knows), rejoin it with your '
            "password; the server's team log refuses an account it removed.",
      );
}

/// What the identity key signs to bring back a member account a restore
/// lost: the core's message (docs/CORE_UNIFICATION.md U6c).
Uint8List rejoinMessage(
  Uint8List challenge,
  String userId,
  String username,
  Uint8List signingPk,
  Uint8List encryptionPk,
  int keyEpoch,
) => hexToBytes(
  syncCore('reseed_message', {
        'rejoin': true,
        'challenge': bytesToHex(challenge),
        'user_id': userId,
        'username': username,
        'signing_pk': bytesToHex(signingPk),
        'encryption_pk': bytesToHex(encryptionPk),
        'key_epoch': keyEpoch,
      })
      as String,
);
