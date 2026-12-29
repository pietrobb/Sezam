/// Sezam VaultService — local vault management with E2E encryption.
///
/// Manages the full lifecycle:
///   - init/unlock/lock
///   - CRUD on entries and folders
///   - in-memory search
///   - offline access via SQLite
///
/// All data is stored encrypted in SQLite. Decryption happens in memory
/// only when the vault is unlocked (KEK available).

import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show debugPrint, visibleForTesting;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:sqflite/sqflite.dart' show DatabaseException, DatabaseExecutor;

import '../models/vault_models.dart';
import 'below_refused.dart';
import 'crypto_service.dart';
import 'database_service.dart';
import 'key_store.dart';
import 'queued_base.dart';
import 'sync_checkpoint.dart';
import 'sync_core.dart';
import 'sync_limits.dart';
import 'sync_service.dart' show SyncService, countedState;
import 'team_log.dart';
import 'team_log_client.dart';
import 'unsent_changes.dart';
import 'write_authority.dart';

/// An entry of this device's own vault as a join carries it into an account:
/// the complete decrypted meta and data (every key, not only those the model
/// knows) and its write policy.
class CarriedEntry {
  final String? parentRef;
  final Map<String, dynamic> meta;
  final Map<String, dynamic> data;
  final String writePolicy;

  const CarriedEntry({
    required this.parentRef,
    required this.meta,
    required this.data,
    required this.writePolicy,
  });

  int? get tier => meta['tier'] is int ? meta['tier'] as int : null;

  VaultEntry get entry => VaultEntry.fromJson(
    '',
    {...meta, ...data},
    parentRef: parentRef,
    writePolicy: writePolicy,
  );
}

Map<String, String> deriveFolderAccessLevels(
  Iterable<Map<String, dynamic>> objects,
  String? currentUserId, {
  TeamState? team,
}) {
  if (currentUserId == null || currentUserId.isEmpty) return const {};

  final folderByDek = <String, String>{};
  for (final object in objects) {
    if (object['object_type'] != 'dek' || object['is_deleted'] == 1) continue;
    final dekId = object['id'] as String?;
    final folderId = object['parent_ref'] as String?;
    if (dekId != null && folderId != null && folderId.isNotEmpty) {
      folderByDek[dekId] = folderId;
    }
  }

  final accessByFolder = <String, String>{};
  for (final object in objects) {
    if (object['object_type'] != 'envelope' ||
        object['is_deleted'] == 1 ||
        object['target_user_id'] != currentUserId) {
      continue;
    }
    final folderId = folderByDek[object['parent_ref']];
    if (team != null &&
        (team.dekIndex.containsKey(object['parent_ref']) ||
            team.folders.containsKey(folderId))) {
      continue;
    }
    final accessLevel = object['access_level'];
    if (folderId == null || (accessLevel != 'read' && accessLevel != 'write')) {
      continue;
    }
    if (accessLevel == 'write' || accessByFolder[folderId] == null) {
      accessByFolder[folderId] = accessLevel as String;
    }
  }
  if (team != null) {
    for (final folder in team.folders.keys) {
      final key = TeamLog.currentKey(team, folder)!;
      final level = team.access[folder]?[currentUserId];
      if (level != null && TeamLog.mayHoldKey(team, currentUserId, key)) {
        accessByFolder[folder] = level;
      }
    }
  }
  return accessByFolder;
}

/// The vault was locked after a flow captured [VaultService.lockGeneration]:
/// it must not unlock it again (review a159e97).
class VaultLockedMeanwhile implements Exception {
  const VaultLockedMeanwhile();

  @override
  String toString() =>
      'The vault was locked meanwhile; unlock it with the current password.';
}

/// The entry changed (a sync pulled a newer version) after the editor opened.
class StaleEntryEditException implements Exception {
  final String entryId;
  final int expectedVersion;
  final int currentVersion;

  const StaleEntryEditException(
    this.entryId, {
    required this.expectedVersion,
    required this.currentVersion,
  });

  @override
  String toString() =>
      'Entry $entryId changed meanwhile (edited v$expectedVersion, '
      'now v$currentVersion)';
}

/// An editor opened on [expectedVersion] must not overwrite a newer version.
void ensureEditBase(VaultEntry existing, int? expectedVersion) {
  if (expectedVersion != null && existing.version != expectedVersion) {
    throw StaleEntryEditException(
      existing.id,
      expectedVersion: expectedVersion,
      currentVersion: existing.version,
    );
  }
}

/// The folder's own DEK for every folder whose DEK we hold (parity with web
/// nearestFolderDekId): a live DEK object whose parent_ref names the folder,
/// the newest ULID winning (a re-key replacement). Tier-2 entry DEKs share
/// the folder's parent_ref but are never the folder's DEK.
Map<String, String> folderDekIdsFrom({
  required Iterable<Map<String, dynamic>> dekRows,
  required Set<String> heldDekIds,
  required Set<String> tier2DekIds,
  TeamState? team,
  String? userId,
}) {
  final result = <String, String>{};
  for (final row in dekRows) {
    final id = row['id'] as String;
    final folderId = row['parent_ref'] as String?;
    if (folderId == null || folderId.isEmpty) continue;
    if ((row['is_deleted'] as int? ?? 0) != 0) continue;
    if (!heldDekIds.contains(id) || tier2DekIds.contains(id)) continue;
    if (team != null &&
        (team.dekIndex.containsKey(id) || team.folders.containsKey(folderId))) {
      continue;
    }
    final current = result[folderId];
    if (current == null || id.compareTo(current) > 0) result[folderId] = id;
  }
  if (team != null) {
    for (final folder in team.folders.keys) {
      final id = TeamLog.currentKey(team, folder)!;
      if (heldDekIds.contains(id) &&
          TeamLog.mayHoldKey(team, userId ?? '', id)) {
        result[folder] = id;
      }
    }
  }
  return result;
}

/// R13 r2-launder: whether sealing what key [dekId] seals with the key of team
/// folder [target] lets a member read it who may not read it now: a folder an
/// admin's new device signed where a member's forged move put it still holds
/// items sealed for their real folder. A key the log does not name is this
/// account's alone. As the desktop's vault/misplaced.py widens.
bool keyWidens(TeamState team, String dekId, String target) {
  final folder = team.dekIndex[dekId]?.first as String?;
  if (folder == null) return true;
  if (folder == target) return false;
  final mayRead = {
    for (final row in TeamLog.keyRecipients(team, folder)) row.first,
  };
  return TeamLog.keyRecipients(
    team,
    target,
  ).any((row) => !mayRead.contains(row.first));
}

/// DEK for (re-)encrypting an object under [parentRef] (parity with web
/// resolveWriteDekId). A personal subtree always uses its private DEK, so the
/// admin's root DEK can never read it. An existing object that stays in its
/// folder keeps the DEK named in its header; anything else uses the nearest
/// folder DEK ([folderDekIds], also one shared with us through an envelope),
/// else the root DEK.
String resolveWriteDekId({
  required String? parentRef,
  required Map<String, VaultNode> nodes,
  required Set<String> heldDekIds,
  required String rootDekId,
  Map<String, String> folderDekIds = const {},
  String? existingDekId,
  String? existingParentRef,
  TeamState? team,
}) {
  final visited = <String>{};
  String? nearestFolderDekId;
  String? teamFolder;
  var nodeId = parentRef;
  while (nodeId != null && nodeId.isNotEmpty) {
    if (!visited.add(nodeId)) {
      throw StateError('Folder hierarchy contains a cycle');
    }
    final node = nodes[nodeId];
    if (node == null) {
      // Above a shared folder lies the owner's tree: no member reads it.
      if (teamFolder != null) break;
      throw StateError('Parent folder is unavailable');
    }
    if (node.personal) {
      final dekId = node.dekId;
      if (dekId == null || !heldDekIds.contains(dekId)) {
        throw StateError('Personal folder key is unavailable');
      }
      return dekId;
    }
    if (team != null &&
        teamFolder == null &&
        TeamLog.isTeamFolder(team, nodeId)) {
      teamFolder = nodeId;
    }
    final folderDekId = folderDekIds[nodeId];
    if (folderDekId != null && heldDekIds.contains(folderDekId)) {
      nearestFolderDekId ??= folderDekId;
    }
    nodeId = node.parentRef;
  }
  if (teamFolder != null) {
    // TL5 (§4.3.2): in a team folder the key is the log's current generation
    // only, never one the rules below pick.
    if (existingDekId != null &&
        existingParentRef == parentRef &&
        keyWidens(team!, existingDekId, teamFolder)) {
      throw TeamLogRefused(
        'it is sealed for another folder than the one it is in; '
        'move it into a folder first',
      );
    }
    final current = TeamLog.currentKey(team!, teamFolder)!;
    if (!heldDekIds.contains(current)) {
      throw TeamLogRefused(
        "this device does not hold the folder's current key",
      );
    }
    return current;
  }
  if (existingDekId != null &&
      existingParentRef == parentRef &&
      heldDekIds.contains(existingDekId)) {
    return existingDekId;
  }
  return nearestFolderDekId ?? rootDekId;
}

/// What one pass over the mirror opened ([VaultService._openMirrorKeys]).
class _KeyLoad {
  final deks = <String, Uint8List>{};

  /// How each key of [deks] was opened: kek, envelope or archive.
  final openedBy = <String, String>{};
  final contested = <String>{};
  String? firstKek;
  bool trusted = false;

  /// The log is refused (INV-7): its team keys open nothing.
  bool refused = false;
}

/// Every client refuses a folder or item with this many folders above it, or
/// more (core authority.rs MAX_DEPTH).
const maxFoldersAbove = 64;

class VaultService {
  static final VaultService _instance = VaultService._();
  factory VaultService() => _instance;
  VaultService._() {
    _db.keepKeyOfText = _keepKeyOfText;
  }

  final _crypto = CryptoService();
  final _db = DatabaseService();

  // Crockford's Base32 alphabet for ULID encoding
  static const _ulidAlphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

  // ── In-memory state (cleared on lock) ──
  Uint8List? _kek;
  final Map<String, Uint8List> _deks = {};
  final Map<String, String> _folderDekIds = {};
  final Set<String> _closedFolders = {};
  final Set<String> _deadOwnKeys = {};
  String? _rootDekId;
  String? _kekDekId;
  Uint8List? _signingSecretKey;
  Uint8List? _signingPublicKey;
  Uint8List? _encryptionSecretKey;
  Uint8List? _encryptionPublicKey;
  String? _userId;
  bool _serverAdmin = false;
  String? _rootNodeId;

  // The organisation's signed team log, replayed (null while it has none).
  LocalTeamLog? teamLog;

  // Decrypted in-memory cache
  final Map<String, VaultNode> _nodes = {};
  final Map<String, VaultEntry> _entries = {};

  bool get isUnlocked => _kek != null;
  Map<String, VaultNode> get nodes => Map.unmodifiable(_nodes);
  Map<String, VaultEntry> get entries => Map.unmodifiable(_entries);
  String? get rootNodeId => _rootNodeId;

  /// SPEC G4: a folder whose key is this account's own and opens with nothing
  /// this phone has, or one below it without a key of its own. It is named
  /// and stops nothing.
  bool doesNotOpen(String? folderId) => _closedFolders.contains(folderId);
  static const folderDoesNotOpen =
      'This folder does not open on this phone: its key does not open with '
      'your password. Nothing was deleted and everything else works. It opens '
      'again as soon as a sync brings a copy of the key that opens: from '
      'another device of yours (change the password on it), or from the admin '
      '(who shares the folder with you again).';

  /// An own key is dead here: the next pull asks for the server's copy of it.
  bool get hasDeadOwnKeys => _deadOwnKeys.isNotEmpty;
  String? get kekDekId => _kekDekId;
  String? get userId => _userId;

  /// INV-3 (review e443cbc): admin as the verified team log says (as on the
  /// desktop); without one nobody is (ROOT_CAUSE_PLAN S6: the log is founded
  /// before a second account joins). The server's unsigned is_admin
  /// ([serverSaysAdmin]) is only passed on to a re-unlock. A refused log, or
  /// one pinned (anchor, confirmed, checkpoint) but not held yet (capability
  /// run 473), holds no log: nobody is admin here.
  bool get isAdmin {
    final team = teamLog?.team;
    return team != null && _userId != null && TeamLog.isAdmin(team, _userId!);
  }

  /// The server's role for this account, passed again to a re-unlock.
  bool get serverSaysAdmin => _serverAdmin;
  Uint8List? get signingSecretKey => _signingSecretKey;
  Uint8List? get signingPublicKey => _signingPublicKey;
  Uint8List? get encryptionPublicKey => _encryptionPublicKey;
  Uint8List? get encryptionSecretKey => _encryptionSecretKey;

  /// Expose the current KEK for biometric enrollment.
  /// Only available while the vault is unlocked.
  Uint8List? get currentKek => _kek;

  // Review 7c10379 (R7-H, mobile): a personal folder created while a
  // .sezam-key import, a password take-over or a QR join moved the local DEKs
  // to another KEK wrapped its key under the old KEK, after the move had read
  // the rows or before the vault switched: the next unlock refused the vault
  // for good. An edit in that gap of a take-over of an identity rotation was
  // overwritten by the move's re-signed copy, or kept the retired key's
  // signature the server refuses. Writing a signed object or a new key and
  // moving the DEKs run one at a time, and the move switches the KEK and the
  // signing key in memory before it lets go.
  Future<void> _kekTail = Future.value();
  static final _kekHeld = Object();

  /// Runs [op] while no other code signs an object, wraps a new key under the
  /// KEK or moves the local DEKs to another KEK; a call made while holding it
  /// runs at once.
  Future<T> whileKekFixed<T>(Future<T> Function() op) {
    if (identical(Zone.current[_kekHeld], this)) return op();
    final previous = _kekTail;
    final released = Completer<void>();
    _kekTail = released.future;
    return previous
        .then((_) => runZoned(op, zoneValues: {_kekHeld: this}))
        .whenComplete(released.complete);
  }

  /// The local DEKs now sit under [kek] and unsent rows are signed with
  /// [signingSecretKey] (SyncService.rekeyLocalVault): an unlocked vault
  /// wraps and signs with them at once, not after its unlock.
  void localDeksMovedTo(Uint8List kek, Uint8List signingSecretKey) {
    if (_kek == null) return;
    _kek = Uint8List.fromList(kek);
    _signingSecretKey = Uint8List.fromList(signingSecretKey);
    _signingPublicKey = Uint8List.fromList(signingSecretKey.sublist(32, 64));
  }

  /// Initialize the database.
  Future<void> init() async {
    await _crypto.init();
    await _db.database; // Ensure DB is created
  }

  /// Unlock the vault with a pre-derived KEK and keypair.
  ///
  /// Called after successful authentication (Argon2id derivation + keypair decrypt).
  Future<void> unlock({
    required Uint8List kek,
    required Uint8List signingSecretKey,
    required Uint8List signingPublicKey,
    Uint8List? encryptionSecretKey,
    Uint8List? encryptionPublicKey,
    required String userId,
    bool isAdmin = false,
    int? unlessLockedSince,
  }) => whileKekFixed(() async {
    if (unlessLockedSince != null && unlessLockedSince != _lockGeneration) {
      throw const VaultLockedMeanwhile();
    }
    _kek = kek;
    _signingSecretKey = signingSecretKey;
    _signingPublicKey = signingPublicKey;
    _encryptionSecretKey = encryptionSecretKey;
    _serverAdmin = isAdmin;
    _userId = userId;
    _rootDekId = null;
    _rootNodeId = null;
    try {
      // Derive encryption public key from secret key if not provided
      if (encryptionPublicKey != null) {
        _encryptionPublicKey = encryptionPublicKey;
      } else if (encryptionSecretKey != null) {
        _encryptionPublicKey = _crypto.scalarmultBase(encryptionSecretKey);
      }

      // Load or generate kekDekId (synthetic KEK ULID for AAD)
      _kekDekId = await _db.getSetting('kek_dek_id');
      if (_kekDekId == null) {
        _kekDekId = _generateId();
        await _db.setSetting('kek_dek_id', _kekDekId!);
      }

      // Unwrap all DEKs from local DB
      await _loadTeamLogOrRefusal();
      await _loadDEKs();
      await _settleQuestions();

      // Decrypt all nodes and entries into memory
      await _loadDecryptedData();
    } catch (_) {
      // A failed unlock leaves the vault fully locked: no KEK, keys or
      // half-loaded DEKs/items behind an isUnlocked == true.
      lock();
      rethrow;
    }
  });

  // Review a159e97: a password take-over waits on the network and then
  // unlocks with the new KEK, so an auto-lock in between was undone. Every
  // lock() counts; unlock(unlessLockedSince:) refuses after a newer one.
  int _lockGeneration = 0;
  int get lockGeneration => _lockGeneration;

  /// Lock the vault — zeroize all keys and clear decrypted data.
  void lock() {
    _lockGeneration++;
    _forgetAll();
  }

  void _forgetAll() {
    if (_kek != null) _crypto.zeroize(_kek!);
    if (_signingSecretKey != null) _crypto.zeroize(_signingSecretKey!);
    if (_encryptionSecretKey != null) _crypto.zeroize(_encryptionSecretKey!);
    for (final dek in _deks.values) {
      _crypto.zeroize(dek);
    }

    _kek = null;
    _signingSecretKey = null;
    _signingPublicKey = null;
    _encryptionSecretKey = null;
    _encryptionPublicKey = null;
    _rootDekId = null;
    _kekDekId = null;
    _userId = null;
    _serverAdmin = false;
    _rootNodeId = null;
    teamLog = null;
    teamLogRefusal = null;
    noTeamLogNotice = const [];
    unopenedDeletedFolders = const [];
    _deks.clear();
    _folderDekIds.clear();
    _closedFolders.clear();
    _deadOwnKeys.clear();
    _nodes.clear();
    _entries.clear();
  }

  // Registration keeps this device's keys; pulls must use the canonical
  // account's trust and envelope recipient, not the temporary 'local' identity.
  void bindRegisteredAccount(
    String userId,
    String previousUserId, {
    bool isAdmin = false,
  }) {
    _ensureUnlocked();
    if (_userId != 'local' && _userId != previousUserId && _userId != userId) {
      throw StateError('Cannot register an already connected vault');
    }
    _userId = userId;
    _serverAdmin = isAdmin;
  }

  // ── Load encrypted data ──

  /// Load and unwrap all DEK objects from local DB: what the mirror opens,
  /// then (R1, review C11) what the key store holds and the mirror no longer
  /// opens.
  Future<void> _loadDEKs() async {
    if (_kek == null) return;
    for (final key in _deks.values) {
      _crypto.zeroize(key);
    }
    _deks.clear();
    _openedBy.clear();
    _fromKeyStore.clear();

    final load = await _openMirrorKeys(teamLog, teamLogRefusal != null);
    _deks.addAll(load.deks);
    _openedBy.addAll(load.openedBy);
    _rootDekId ??= load.firstKek;
    if (load.contested.contains(_rootDekId)) _rootDekId = null;
    await _keepKeysOfUnsent(load);
    await _openFromKeyStore(load);
  }

  /// What the mirror (key rows, envelopes, own archives) opens under [log] ([refused]: the log is refused, INV-7),
  /// into a load of its own: [_loadDEKs] takes it as the phone's keys,
  /// [keepAllOpenable] keeps it.
  Future<_KeyLoad> _openMirrorKeys(LocalTeamLog? log, bool refused) async {
    final load = _KeyLoad()..refused = refused;
    // No log (or a refused one, INV-7): no pin is read, an unreadable one is the refusal.
    load.trusted =
        log != null &&
        localTeamLogTrusted(
          log,
          await readConfirmedTeamGenesis(_userId!),
          _userId!,
          _signingPublicKey == null ? null : bytesToHex(_signingPublicKey!),
          _encryptionPublicKey == null
              ? null
              : bytesToHex(_encryptionPublicKey!),
        );
    final trusted = load.trusted;

    final dekRows = await _db.getObjectsByType('dek');
    final kekOpened = <String>{};
    final contested = load.contested;
    final refusedKeys = !refused ? const <String>{} : await _teamKeyIds();
    for (final row in dekRows) {
      final payload = row['payload'] as Uint8List;
      final dekId = row['id'] as String;
      if (refusedKeys.contains(dekId)) continue;
      final team = log?.team;
      if (team != null &&
          team.dekIndex.containsKey(dekId) &&
          (!trusted || !TeamLog.mayHoldKey(team, _userId ?? '', dekId))) {
        continue;
      }
      if (!_crypto.isEncryptedEnvelope(payload)) continue;
      try {
        final dekBytes = _crypto.unwrapDEK(
          payload,
          _kek!,
          dekId,
          version: row['version'] as int? ?? 1,
        );
        load.deks[dekId] = dekBytes;
        load.openedBy[dekId] = 'kek';
        kekOpened.add(dekId);
        load.firstKek ??= dekId;
      } catch (_) {
        // Another user's, under his KEK, or an own one no password opens (the
        // KEK opened the account's keypair): what it seals is shown as locked
        // and the rest opens. It kept the whole vault shut (SPEC G4).
      }
    }
    final team = log?.team;
    if (team != null &&
        _encryptionSecretKey != null &&
        _encryptionPublicKey != null &&
        await readConfirmedTeamGenesis(_userId!) == team.genesisHash) {
      // Review 9 Q3: a box that names another key than the one this phone
      // holds for the same folder key locked the whole vault. Neither copy is
      // trusted: that key is held back (its folder stays unreadable and is
      // never written under it), the rest of the vault opens.
      for (final row in await _db.getObjectsByType('envelope')) {
        final dekId = row['parent_ref'] as String?;
        final signer = row['signer_id'] as String? ?? '';
        if (dekId == null ||
            contested.contains(dekId) ||
            row['target_user_id'] != _userId ||
            !TeamLog.envelopeValid(
              team,
              signer,
              _userId!,
              dekId,
              row['access_level'] as String?,
              bytesToHex(_encryptionPublicKey!),
            )) {
          continue;
        }
        final sender = team.members[signer]!;
        try {
          final payload = row['payload'] as Uint8List;
          if (!_crypto.verifyDetached(
            signature: row['client_signature'] as Uint8List,
            message: _crypto.buildSyncSignatureData(
              id: row['id'] as String,
              objectType: 'envelope',
              parentRef: dekId,
              targetUserId: _userId,
              isDeleted: 0,
              version: row['version'] as int,
              payloadHashHex: _crypto.sha256Hex(payload),
            ),
            publicKey: hexToBytes(sender.signingPk),
          )) {
            continue;
          }
          final key = _crypto.openAccessEnvelope(
            payload,
            _encryptionSecretKey!,
            hexToBytes(sender.encryptionPk),
          );
          final held = load.deks[dekId];
          if (held != null) {
            var difference = 0;
            for (var i = 0; i < held.length; i++) {
              difference |= held[i] ^ key[i];
            }
            _crypto.zeroize(key);
            if (difference != 0) {
              _crypto.zeroize(load.deks.remove(dekId)!);
              load.openedBy.remove(dekId);
              contested.add(dekId);
            } else {
              // The log's envelope gives the same key: kept bound to the
              // log's record, not as an own key of another author (C5a).
              load.openedBy[dekId] = 'envelope';
            }
          } else {
            load.deks[dekId] = key;
            load.openedBy[dekId] = 'envelope';
          }
        } catch (_) {
          // A damaged or old-identity envelope supplies no key.
        }
      }
    }
    if (team != null && trusted && !refused) {
      await _openThroughOwnArchive(team, kekOpened, contested, load);
    }
    return load;
  }

  /// How each key of [_deks] was opened ([_KeyLoad.openedBy]), or 'created'
  /// here; none for one the key store itself gave ([_fromKeyStore]).
  final Map<String, String> _openedBy = {};

  /// R1 (review C11): keys of [_deks] the key store gave this load (the
  /// mirror no longer opens them).
  final Set<String> _fromKeyStore = {};

  /// The keys this load took from the key store, not from the mirror.
  @visibleForTesting
  Set<String> get keysFromKeyStore => Set.unmodifiable(_fromKeyStore);

  /// R19 #523 (capability run 823), as the desktop's _open_through_own_archive
  /// and the web's Step 1c: this account's re-key withdrew the envelope
  /// another admin's re-key had given it and left the old key in an archive
  /// under its new key; the server then lost the re-key's log record. The log
  /// here names the old key current and no envelope opens it. The archive's
  /// key is this account's own (the KEK opened it) and the log names it not:
  /// exactly one key may come out, and it must open an archive its own re-key
  /// left (a dek_archive whose parent_ref is the key).
  Future<void> _openThroughOwnArchive(
    TeamState team,
    Set<String> kekOpened,
    Set<String> contested,
    _KeyLoad load,
  ) async {
    final archives = [
      for (final row in await _db.getObjectsByType('dek_archive'))
        if (row['is_deleted'] != 1 && row['parent_ref'] is String) row,
    ];
    if (archives.isEmpty) return;
    // The key an archive under `wrapping` (the key its parent_ref names) holds.
    Uint8List? open(Map<String, dynamic> row, Uint8List wrapping) {
      try {
        final payload = row['payload'] as Uint8List;
        if (_crypto.envelopeDekId(payload) != row['parent_ref']) return null;
        return _crypto.unwrapDEK(
          payload,
          wrapping,
          row['id'] as String,
          version: row['version'] as int? ?? 1,
        );
      } catch (_) {
        return null;
      }
    }

    bool same(Uint8List a, Uint8List b) {
      if (a.length != b.length) return false;
      var difference = 0;
      for (var i = 0; i < a.length; i++) {
        difference |= a[i] ^ b[i];
      }
      return difference == 0;
    }

    // `raw` is `dekId`: it opens an archive `dekId`'s own re-key left.
    bool isKey(String dekId, Uint8List raw) =>
        archives.where((row) => row['parent_ref'] == dekId).any((row) {
          final older = open(row, raw);
          if (older == null) return false;
          _crypto.zeroize(older);
          return true;
        });

    for (final MapEntry(key: dekId, value: index) in team.dekIndex.entries) {
      if (load.deks.containsKey(dekId) ||
          contested.contains(dekId) ||
          TeamLog.currentKey(team, index[0] as String) != dekId ||
          !TeamLog.mayHoldKey(team, _userId!, dekId)) {
        continue;
      }
      final opened = <Uint8List>[];
      for (final row in archives) {
        final own = row['parent_ref'] as String;
        final wrapping = load.deks[own];
        if (wrapping == null ||
            !kekOpened.contains(own) ||
            team.dekIndex.containsKey(own)) {
          continue;
        }
        final raw = open(row, wrapping);
        if (raw == null) continue;
        if (raw.length == 32 &&
            isKey(dekId, raw) &&
            !opened.any((other) => same(other, raw))) {
          opened.add(raw);
        } else {
          _crypto.zeroize(raw);
        }
      }
      if (opened.length == 1) {
        load.deks[dekId] = opened.single;
        load.openedBy[dekId] = 'archive';
      } else {
        opened.forEach(_crypto.zeroize);
      }
    }
  }

  /// The confirmed log's record of [dekId] (genesis, folder, author), or
  /// null when [team] does not name it.
  static KeyBinding? _namedRecord(TeamState? team, String dekId) {
    final at = team?.dekIndex[dekId];
    if (team == null || at == null) return null;
    final folder = at[0] as String;
    for (final gen in team.folders[folder] ?? const <List<String>>[]) {
      if (gen[0] == dekId) {
        return (genesis: team.genesisHash, folder: folder, author: gen[1]);
      }
    }
    return null;
  }

  /// R1 (plan 3.7, review C11): after the mirror, a key this phone kept and
  /// the mirror no longer opens (a full resync took the server's rows, the
  /// server lost an envelope or an archive). The core decides each use
  /// (held_key_use, INV-9): against the trusted log, whether it lets this
  /// account hold the key now, and the record the key was kept under. A
  /// contested key (two copies disagree, review 9 Q3) is not taken from the
  /// store either.
  Future<void> _openFromKeyStore(_KeyLoad load) async {
    // INV-7: while the log is refused the store gives nothing. Without the
    // log the core opens every unbound row, and an unbound row may be a team
    // key: an own key kept before the log named it, or an own-KEK copy of
    // another author's key (review C5a). The mirror's list of a refused
    // log's keys (_teamKeyIds) is built from rows the server may have lost
    // and from a copy that may not parse (local_damaged), so it cannot tell
    // them apart. Personal keys still open from the mirror; the store is used
    // again once the refusal ends (the copy fetched again, or forget-pin).
    if (load.refused) return;
    final db = await _db.database;
    final team = teamLog?.team;
    for (final dekId in await keptIds(db)) {
      if (_deks.containsKey(dekId) || load.contested.contains(dekId)) {
        continue;
      }
      final record = _namedRecord(team, dekId);
      final named = record == null
          ? null
          : {
              'genesis': record.genesis,
              'folder': record.folder,
              'author': record.author,
              'may_use':
                  load.trusted && TeamLog.mayHoldKey(team!, _userId!, dekId),
            };
      final Uint8List? key;
      try {
        key = await openHeldKey(
          db,
          crypto: _crypto,
          kek: _kek!,
          dekId: dekId,
          named: named,
          user: _userId!,
        );
      } on SyncCoreRefusal {
        continue; // An unknown source or state is refused, not used.
      }
      if (key == null) continue;
      _deks[dekId] = key;
      _fromKeyStore.add(dekId);
    }
  }

  /// R1 (plan 3.7, review C11): keeps every key the mirror opens now in the
  /// append-only key store, before anything prunes what opens it. Run on
  /// write paths only: at the end of every pull, before a full resync
  /// replaces the mirror, and before the KEK or the identity changes (never
  /// on unlock or a read). Returns how many keys were added.
  Future<int> keepAllOpenable() => whileKekFixed(() async {
    if (!isUnlocked || _userId == null || _kekDekId == null) return 0;
    LocalTeamLog? log;
    var refused = false;
    try {
      log = await _loadTeamLog();
    } on TeamLogMismatch {
      refused = true;
    }
    final load = await _openMirrorKeys(log, refused);
    try {
      return await _keep(load, log?.team);
    } finally {
      load.deks.values.forEach(_crypto.zeroize);
    }
  });

  Future<int> _keep(_KeyLoad load, TeamState? team) async {
    var added = 0;
    await (await _db.database).transaction((txn) async {
      for (final MapEntry(key: dekId, value: source) in load.openedBy.entries) {
        final raw = load.deks[dekId];
        if (raw == null) continue;
        final outcome = await _keepKey(txn, dekId, raw, source, team);
        if (outcome == 'kept' || outcome == 'conflict') added++;
      }
    });
    return added;
  }

  /// Keeps [raw], opened by way of [source], under the record [team] has of
  /// it ([keepKey]).
  Future<String> _keepKey(
    DatabaseExecutor txn,
    String dekId,
    Uint8List raw,
    String source,
    TeamState? team,
  ) {
    final user = _userId!;
    // Only a trusted log's record: under an untrusted log no key it names is
    // opened (the key rows it names are skipped, the envelopes need the
    // pinned genesis, which the core's trust rule takes as trust
    // (core/src/trust.rs log_trusted), and the archive and import paths need
    // a trusted log), so the record is null there.
    final record = _namedRecord(team, dekId);
    // Review C5a: an own key (its KEK opened it) is bound only to a record of
    // this account.
    final binding =
        record != null &&
            (source == 'kek' || source == 'created') &&
            record.author != user
        ? null
        : record;
    final named = record == null
        ? null
        : {
            'genesis': record.genesis,
            'folder': record.folder,
            'author': record.author,
            'may_use': true,
          };
    return keepKey(
      txn,
      crypto: _crypto,
      kek: _kek!,
      kekId: keyStoreKekId(_kekDekId!, _kek!),
      dekId: dekId,
      raw: raw,
      source: source,
      binding: binding,
      matchesLog: (entry) => heldKeyUse(entry, named, user)['use'] == 'open',
    );
  }

  /// The key a text typed here is sealed under is kept in the transaction
  /// that stores the text ([DatabaseService.keepKeyOfText]). Whatever a pull
  /// brings later (another key for the folder, a right taken away, a full
  /// resync), the text opens on this phone.
  Future<void> _keepKeyOfText(
    DatabaseExecutor txn,
    String objectType,
    Uint8List payload,
  ) async {
    final dekId = _sealedUnder(objectType, payload);
    final raw = _deks[dekId];
    final source = _openedBy[dekId];
    // The store gave it (kept already), or the vault was locked meanwhile:
    // the next unlock keeps it ([_keepKeysOfUnsent]).
    if (dekId == null || raw == null || source == null) return;
    await _keepKey(txn, dekId, raw, source, teamLog?.team);
  }

  /// A key made here, usable from now on.
  void _holdNewKey(String dekId, Uint8List dek) {
    _deks[dekId] = dek;
    _openedBy[dekId] = 'created';
  }

  /// A phone that locks itself between the typing and the storing stores the
  /// text without its key ([_keepKeyOfText]): the next unlock keeps it. Not
  /// while the log is refused or not trusted yet: a key kept without the
  /// record the log has of it would not open again as the folder's key.
  Future<void> _keepKeysOfUnsent(_KeyLoad load) async {
    final log = teamLog;
    if (load.refused || (log != null && !load.trusted)) return;
    final db = await _db.database;
    final kept = await keptIds(db);
    final keys = <(String, Uint8List, String)>[];
    for (final row in await _db.getDirtyObjects()) {
      final dekId = _sealedUnder(
        row['object_type'] as String,
        row['payload'] as Uint8List,
      );
      if (dekId == null || !kept.add(dekId)) continue;
      final held = _deks[dekId];
      final raw = held == null
          ? await _ownWrappedDek(dekId)
          : Uint8List.fromList(held);
      if (raw != null) keys.add((dekId, raw, _openedBy[dekId] ?? 'kek'));
    }
    if (keys.isEmpty) return;
    try {
      await db.transaction((txn) async {
        for (final (dekId, raw, source) in keys) {
          await _keepKey(txn, dekId, raw, source, log?.team);
        }
      });
    } on DatabaseException catch (e) {
      // A full disk keeps nobody out of his vault (INV-7).
      debugPrint('Keys of unsent text not kept yet: ${e.runtimeType}');
    } finally {
      for (final (_, raw, _) in keys) {
        _crypto.zeroize(raw);
      }
    }
  }

  /// Every key this phone kept as [dekId], whatever the log says of it today:
  /// only to read this phone's own unsent text and the copy it was made on.
  /// What leaves the phone is sealed with a key of [_deks].
  Future<List<Uint8List>> _keptKeys(String dekId) async => [
    if (_kek != null)
      for (final row in await keptRows(await _db.database, dekId))
        ?openKept(_crypto, _kek!, row),
  ];

  /// Review f474fc4 R18-M2: an organisation an older server made has members
  /// and no team log. The phone keeps the folders other accounts shared with
  /// this one out of view (S6.4: their writes count only through the log),
  /// and the server takes nobody as the admin until the log exists. Both are
  /// said here (Settings), with the way out, instead of folders just missing.
  List<String> noTeamLogNotice = const [];

  List<String> _noTeamLogNotice(
    List<Map<String, dynamic>> objects,
    Set<String> held,
  ) {
    if (teamLog != null || teamLogRefusal != null || _userId == null) {
      return const [];
    }
    final own = _userId!;
    final live = [
      for (final row in objects)
        if (row['is_deleted'] != 1) row,
    ];
    final others = live.any(
      (row) =>
          (row['object_type'] == 'envelope' &&
              row['target_user_id'] != null &&
              row['target_user_id'] != own) ||
          !isOwnRow(row, own),
    );
    if (!others) return const [];
    final byId = {for (final row in live) row['id'] as String: row};
    // Only folders shared with this account: another member's own root is
    // pulled too, but it was never this account's to open.
    final shared = {
      for (final row in live)
        if (row['object_type'] == 'envelope' && row['target_user_id'] == own)
          byId[row['parent_ref']]?['parent_ref'] as String?,
    };
    final waiting = live
        .where(
          (row) =>
              row['object_type'] == 'node' &&
              held.contains(row['id']) &&
              !isOwnRow(row, own) &&
              shared.contains(row['id']) &&
              !(shared.contains(row['parent_ref']) &&
                  held.contains(row['parent_ref'])),
        )
        .length;
    return [
      if (_serverAdmin)
        'Organizácia ešte nemá tímový denník. Kým má aj iné účty, server bez '
            'neho nikoho neberie ako admina (pozvánky, schválenia, odobratia, '
            'organizačná obnova, nové zdieľané priečinky). Založte ho v '
            'desktopovej aplikácii: Tím → Start Team Log alebo '
            '„sezam team-log init“. Dáta ostávajú, nič netreba zdieľať znova.',
      if (waiting > 0)
        'Priečinky zdieľané s vami pred tímovým denníkom ($waiting) čakajú na '
            'denník: telefón berie kľúče iných účtov len cez neho. Admin ho '
            'založí v desktopovej aplikácii (Tím → Start Team Log alebo '
            '„sezam team-log init“); potom potvrďte jeho odtlačok tu (Dôvera '
            'tímu) a synchronizujte. Admin ich nemusí zdieľať znova.',
    ];
  }

  /// Load and decrypt all nodes and entries from local DB into memory.
  Future<void> _loadDecryptedData() async {
    // The screens show what was there until all of it is read again.
    final nodes = <String, VaultNode>{};
    final entries = <String, VaultEntry>{};

    final allObjects = await _db.getAllObjects();
    final folderAccessLevels = deriveFolderAccessLevels(
      allObjects,
      _userId,
      team: teamLog?.team,
    );
    // Review 7c10379 H4: not what its author could not write there.
    final unauthorized = unauthorizedWrites(
      allObjects,
      _userId,
      team: teamLog?.team,
      teamAdmins: teamLog == null
          ? null
          : logAdmins(teamLog!.records, teamLog!.team),
    );
    noTeamLogNotice = _noTeamLogNotice(allObjects, unauthorized);

    // Decrypt nodes. A queued copy is this phone's own change, whoever made
    // the object: a removal of its author hid it, and nothing could settle or
    // drop it.
    final nodeRows = await _db.getObjectsByType('node');
    for (final row in nodeRows) {
      if (unauthorized.contains(row['id']) && row['queued'] != 1) continue;
      try {
        final id = row['id'] as String;
        final parentRef = row['parent_ref'] as String?;
        final dekId = _sealedUnder('node', row['payload'] as Uint8List);
        final (json, _) = await _openedHere(row);
        // Review 18c300f R16-H2: the personal mark is what the sealed meta
        // says; it counts on a folder this account signed (a teammate
        // holding a team key could seal one that says it), as the web's.
        json['personal'] =
            dekId != null && json['personal'] == true && isOwnRow(row, _userId);
        nodes[id] = VaultNode.fromJson(
          id,
          json,
          parentRef: parentRef,
          version: row['version'] as int,
          commitSeq: row['commit_seq'] as int?,
          dekId: dekId,
        );

        // Find root node (no parent). TL7: a personal root is top-level
        // too but never the root.
        if ((parentRef == null || parentRef.isEmpty) && !nodes[id]!.personal) {
          _rootNodeId = id;
        }
      } catch (e) {
        // Skip nodes that fail to decrypt
      }
    }

    // The root DEK is the one the root folder is encrypted with — not merely
    // the first DEK that unwraps (that could be a personal DEK).
    final rootNodeDekId = nodes[_rootNodeId]?.dekId;
    if (rootNodeDekId != null && _deks.containsKey(rootNodeDekId)) {
      _rootDekId = rootNodeDekId;
    }

    // Decrypt entries
    final entryRows = await _db.getObjectsByType('entry');
    for (final row in entryRows) {
      if (unauthorized.contains(row['id']) && row['queued'] != 1) continue;
      try {
        final id = row['id'] as String;
        final parentRef = row['parent_ref'] as String?;
        final (meta, data) = await _openedHere(row);
        entries[id] = VaultEntry.fromJson(
          id,
          {...meta, ...data},
          parentRef: parentRef,
          version: row['version'] as int,
          commitSeq: row['commit_seq'] as int?,
          ownerId: row['owner_id'] as String?,
          dekId: _sealedUnder('entry', row['payload'] as Uint8List),
          writePolicy: row['write_policy'] as String? ?? 'owner_only',
          accessLevel: parentRef == null ? null : folderAccessLevels[parentRef],
        );
      } catch (e) {
        // Skip entries that fail to decrypt
      }
    }

    // INV-7: while the log is refused only the personal tree shows; the
    // rules from before the log no longer decide (a server's folder, a
    // plaintext one, the organisation's tree under a key it holds).
    if (teamLogRefusal != null) {
      final shown = refusedLogPersonalTree(
        allObjects,
        _userId,
        personalNodes: {
          for (final n in nodes.values)
            if (n.personal) n.id,
        },
        dekIds: {
          for (final n in nodes.values) n.id: n.dekId,
          for (final e in entries.values) e.id: e.dekId,
        },
        heldDekIds: _deks.keys.toSet(),
        tier2Entries: {
          for (final e in entries.values)
            if (e.tier == 2) e.id,
        },
      );
      // What was typed here and is not sent stays in sight whatever the log.
      final unsent = {
        for (final row in allObjects)
          if (row['queued'] == 1) row['id'],
      };
      bool hidden(String id) => !shown.contains(id) && !unsent.contains(id);
      nodes.removeWhere((id, _) => hidden(id));
      entries.removeWhere((id, _) => hidden(id));
      if (!nodes.containsKey(_rootNodeId)) _rootNodeId = null;
    }

    final dekRows = await _db.getObjectsByType('dek');
    // Locked meanwhile: what was read since goes too, the keys as well.
    if (!isUnlocked) return _forgetAll();
    _nodes
      ..clear()
      ..addAll(nodes);
    _entries
      ..clear()
      ..addAll(entries);
    _folderDekIds
      ..clear()
      ..addAll(
        folderDekIdsFrom(
          dekRows: dekRows,
          heldDekIds: _deks.keys.toSet(),
          team: teamLog?.team,
          userId: _userId,
          tier2DekIds: {
            for (final entry in entries.values)
              if (entry.tier == 2 && entry.dekId != null) entry.dekId!,
          },
        ),
      );

    // R13 phone-check: a folder shared from another account's tree, its name
    // sealed under a parent's key this account lacks, is shown under the
    // desktop's placeholder (crud.py _sealed_folder_name): without it a
    // member could neither see the folder nor write in it.
    // SPEC G4: so is an own one whose name is sealed under a dead key. The
    // oldest such at the top is the root when none opened.
    final team = teamLog?.team;
    _closedFolders.clear();
    _deadOwnKeys
      ..clear()
      ..addAll([
        // A refused log names itself and its own way out.
        if (teamLogRefusal == null)
          for (final row in dekRows)
            if (!_deks.containsKey(row['id']) &&
                isOwnRow(row, _userId) &&
                (team == null ||
                    !team.dekIndex.containsKey(row['id']) ||
                    TeamLog.mayHoldKey(team, _userId!, row['id'] as String)))
              row['id'] as String,
      ]);
    for (final row in [
      ...nodeRows,
    ]..sort((a, b) => (a['id'] as String).compareTo(b['id'] as String))) {
      final id = row['id'] as String;
      final payload = row['payload'] as Uint8List;
      final own =
          isOwnRow(row, _userId) &&
          _crypto.isEncryptedEnvelope(payload) &&
          _deadOwnKeys.contains(_crypto.envelopeDekId(payload));
      if (_nodes.containsKey(id) ||
          unauthorized.contains(id) ||
          !own && !_folderDekIds.containsKey(id)) {
        continue;
      }
      final parentRef = row['parent_ref'] as String?;
      final top = parentRef == null || parentRef.isEmpty;
      _nodes[id] = VaultNode(
        id: id,
        name: '(${own ? '' : 'shared '}folder ${id.substring(id.length - 8)})',
        parentRef: parentRef,
        version: row['version'] as int,
        personal: own && top && _rootNodeId != null && _rootNodeId != id,
      );
      if (!own || !top) continue;
      _rootNodeId ??= id;
      _closedFolders.add(id); // what is in it is sealed with the same key
    }
    _findClosedFolders(dekRows);
  }

  void _findClosedFolders(List<Map<String, dynamic>> dekRows) {
    if (_deadOwnKeys.isEmpty) return;
    final dead = {
      for (final row in dekRows)
        if (_deadOwnKeys.contains(row['id'])) row['parent_ref'] as String?,
    };
    // A key that names a folder may be a tier-2 item's in it: then what else
    // is in the folder opens.
    final open = {
      ..._folderDekIds.keys,
      for (final e in _entries.values)
        if (e.tier != 2) e.parentRef,
      for (final n in _nodes.values)
        if (n.dekId != null) n.parentRef,
    };
    for (final node in _nodes.values) {
      final seen = <String>{};
      for (VaultNode? at = node; at != null && seen.add(at.id);) {
        final closed = _closedFolders.contains(at.id);
        if (!closed && open.contains(at.id)) break;
        if (closed || dead.contains(at.id)) {
          _closedFolders.add(node.id);
          break;
        }
        at = _nodes[at.parentRef];
      }
    }
  }

  // ── CRUD Operations ──

  /// Generate a proper ULID (26 chars, Crockford's Base32).
  ///
  /// Format: 10 chars timestamp (ms since epoch) + 16 chars random.
  /// Uses Crockford's Base32 alphabet: 0-9A-HJKMNP-TV (no I, L, O, U).
  String _generateId() {
    final now = DateTime.now().millisecondsSinceEpoch;
    final rng = Random.secure();

    // Encode 48-bit timestamp as 10 Crockford Base32 chars (big-endian)
    final ts = StringBuffer();
    var t = now;
    for (var i = 9; i >= 0; i--) {
      ts.write(_ulidAlphabet[t & 0x1F]);
      t >>= 5;
    }
    final tsStr = ts.toString().split('').reversed.join();

    // 16 random Crockford Base32 chars (80 bits of randomness)
    final rand = StringBuffer();
    for (var i = 0; i < 16; i++) {
      rand.write(_ulidAlphabet[rng.nextInt(32)]);
    }

    return '$tsStr${rand.toString()}';
  }

  /// Review 12 of d70aba5: every client refuses a folder or item with
  /// [maxFoldersAbove] folders or more above it (core authority.rs,
  /// R11-P1-1). One put in [folderId] must stay within that, or this phone
  /// keeps what the other devices refuse.
  Future<void> _requireWithinDepth(String folderId) async {
    var above = 0;
    final seen = <String>{};
    String? current = folderId;
    while (current != null && seen.add(current) && above < maxFoldersAbove) {
      above++;
      current = (await _db.getObject(current))?['parent_ref'] as String?;
    }
    if (above >= maxFoldersAbove) {
      throw StateError(
        'Too deep: the other devices refuse a folder or item with '
        '$maxFoldersAbove folders or more above it.',
      );
    }
  }

  String _writeDekId(
    String? parentRef, {
    String? existingDekId,
    String? existingParentRef,
  }) {
    if (doesNotOpen(parentRef)) {
      // What is in there under another key, that opens, keeps it, as on the
      // desktop (in a team folder _assertTeamLogAllows has the last word).
      if (_deks.containsKey(existingDekId)) return existingDekId!;
      throw StateError(folderDoesNotOpen);
    }
    return resolveWriteDekId(
      parentRef: parentRef,
      nodes: _nodes,
      heldDekIds: _deks.keys.toSet(),
      rootDekId: _rootDekId!,
      folderDekIds: _folderDekIds,
      existingDekId: existingDekId,
      existingParentRef: existingParentRef,
      team: teamLog?.team,
    );
  }

  /// Verify cached signatures and continuity before any local key is used.
  /// Corruption must not downgrade the vault to the rules of a vault without one.
  /// INV-7: a refusal names its cause; unlock and reload keep it in
  /// [teamLogRefusal] and open the personal tree only, never lock on it.
  /// [replacingUnreadableTrust]: the founder review, whose confirmation
  /// replaces trust records that cannot be read (capability run 411), reads
  /// them as absent; the copy is still held to the pins of the checkpoint.
  Future<LocalTeamLog?> _loadTeamLog({
    bool replacingUnreadableTrust = false,
  }) async {
    TeamLogMismatch? unreadable;
    Future<T?> trust<T>(Future<T?> Function(String) read) async {
      try {
        return await read(_userId!);
      } on TeamLogMismatch catch (e) {
        if (!replacingUnreadableTrust) unreadable ??= e;
        return null;
      }
    }

    try {
      final confirmed = await trust(readConfirmedTeamGenesis);
      final raw = await _db.getSetting(teamLogRecordsSetting);
      final saved = await _db.getSyncState('sync_checkpoint:$_userId');
      final checkpoint = saved == null
          ? null
          : decodeSyncCheckpoint(saved, _kek!, _userId!);
      final pins = [
        if (teamLog != null) teamLogPin(teamLog!.team)!,
        if (checkpoint?['team_log'] != null)
          checkpoint!['team_log'] as Map<String, dynamic>,
      ];
      // Unreadable, it may hold any pin above: the team is refused
      // (local_damaged) even with no account anchor noted (run 412).
      final forgotten = await trust(readForgottenTeamGenesis);
      final anchor = await trust(readAccountTeamGenesis);
      final held = _heldGenesis(raw);
      // docs/CORE_UNIFICATION.md U7f: whether and why is the core's
      // (core/src/teamlog/local.rs).
      final refusal = syncCore('team_log_local_refusal', {
        'unreadable': unreadable?.detail,
        'anchor': anchor,
        'forgotten': forgotten ?? const <String>[],
        'confirmed': confirmed,
        'pins': [for (final pin in pins) pin['genesis_hash']],
        'held': held == null ? null : {'genesis': held},
      });
      if (refusal is Map) {
        if (refusal['what'] == 'trust') throw unreadable!;
        throw TeamLogMismatch(
          'names another genesis than the account keys (another server, or a log left elsewhere)',
          refusal['cause'] as String,
        );
      }
      if (raw == null &&
          pins.isEmpty &&
          (confirmed == null || (await _db.getAllObjects()).isEmpty)) {
        // Review c02cc47 R17-R9s T2 (Q2): after forgetTeamLogPin the phone
        // holds no log; read as "no log ever", the server's is_admin and
        // member list decided again until the team's new log was followed.
        // Whether and why is the core's (core/src/teamlog/local.rs none_held).
        final left = syncCore('team_log_none_held', {
          'forgotten': forgotten ?? const <String>[],
          'who': 'this phone',
        });
        if (left is Map) {
          throw TeamLogMismatch(
            left['detail'] as String,
            left['cause'] as String,
          );
        }
        return null;
      }
      return verifiedTeamLogCopy(raw, confirmed, pins, verifyEd25519);
    } on TeamLogMismatch catch (e) {
      if (e.cause != null) rethrow;
      throw _localDamaged(e.detail);
    } catch (e) {
      throw _localDamaged('$e');
    }
  }

  static TeamLogMismatch _localDamaged(String detail) => TeamLogMismatch(
    'copy held on this phone cannot be verified ($detail); the next sync fetches it '
        'again, held to the genesis and the head this phone saw',
    'local_damaged',
  );

  /// The genesis the cached copy [raw] holds: its first record, once it
  /// verifies as a genesis. Capability run 418: a damaged first record named
  /// its own hash as another genesis (anchor_conflict) instead of local
  /// damage the next sync repairs under the pins.
  String? _heldGenesis(String? raw) {
    try {
      final records = jsonDecode(raw!) as List;
      return TeamLog(
        verifyEd25519,
      ).replay([Map<String, dynamic>.from(records.first as Map)]).genesisHash;
    } catch (_) {
      return null;
    }
  }

  /// What this phone holds for the core's anchor rule (core/src/teamlog/
  /// local.rs anchor_pin, capability run 709), read before the vault opens:
  /// the genesis its copy holds and the checkpoint's pin, the checkpoint
  /// opened under one of [keks]. One none of them opens may pin another log:
  /// nothing is pinned from the keys then (unreadable).
  Future<Map<String, Object?>> heldTeamLogPins(
    String userId,
    List<Uint8List?> keks,
  ) async {
    try {
      if (!await DatabaseService.vaultExists()) return const {};
    } catch (_) {
      return const {};
    }
    final held = _heldGenesis(await _db.getSetting(teamLogRecordsSetting));
    final saved = await _db.getSyncState('sync_checkpoint:$userId');
    String? pin;
    String? unreadable = saved == null ? null : 'sync checkpoint';
    for (final kek in keks) {
      if (saved == null || unreadable == null) break;
      if (kek == null) continue;
      try {
        final team = decodeSyncCheckpoint(saved, kek, userId)['team_log'];
        pin = team is Map ? team['genesis_hash'] as String? : null;
        unreadable = null;
      } catch (_) {}
    }
    return {
      'unreadable': unreadable,
      'pins': [pin],
      'held': held == null ? null : {'genesis': held},
    };
  }

  /// INV-7: why the team log is refused on this phone now (cause and way
  /// out), or null. While set, [teamLog] is null, no team key is opened, and
  /// only writes in the personal tree are taken.
  TeamLogMismatch? teamLogRefusal;

  Future<void> _loadTeamLogOrRefusal() async {
    try {
      teamLog = await _loadTeamLog();
      teamLogRefusal = null;
    } on TeamLogMismatch catch (e) {
      teamLog = null;
      teamLogRefusal = e;
    }
  }

  /// Keys a team envelope, a folder or a record of the cached copy names:
  /// while the log is refused only the others (personal, tier-2) are opened.
  Future<Set<String>> _teamKeyIds() async {
    final ids = <String>{
      for (final row in await _db.getObjectsByType('envelope'))
        if (row['parent_ref'] != null) row['parent_ref'] as String,
      for (final row in await _db.getObjectsByType('dek'))
        if (row['parent_ref'] != null) row['id'] as String,
    };
    try {
      final records =
          jsonDecode((await _db.getSetting(teamLogRecordsSetting))!) as List;
      final bodies = [
        for (final record in records)
          if (record is Map && record['body'] is String) record['body'],
      ];
      ids.addAll(
        (syncCore('authority_team_key_ids', {'bodies': bodies}) as List)
            .cast<String>(),
      );
    } catch (_) {
      // No copy, or one that does not parse.
    }
    return ids;
  }

  /// INV-7: which queued rows go out while the log is refused: the personal
  /// tree's (the write gate checked from and to when they were written) and
  /// keys of its own. The team's wait, named with the refusal.
  Future<bool Function(Map<String, dynamic>)> sendableWhileRefused() async {
    final teamKeys = await _teamKeyIds();
    final tree = _personalTree();
    return (row) {
      final id = row['id'] as String;
      final parent = row['parent_ref'] as String?;
      return switch (row['object_type']) {
        'dek' => parent == null && !teamKeys.contains(id),
        'node' =>
          parent == null ? _nodes[id]?.personal == true : tree.contains(parent),
        'entry' => tree.contains(parent),
        _ => false,
      };
    };
  }

  /// The folders that are a personal root or lie below one (the core's
  /// authority_personal_tree over the folders this phone opened).
  Set<String> _personalTree() => personalTree([
    for (final node in _nodes.values)
      {
        'id': node.id,
        'object_type': 'node',
        'parent_ref': node.parentRef,
        'dek_id': node.dekId,
        'personal': node.personal,
      },
  ], null)['tree']!;

  Future<({String userId, String genesis, int generation})>
  reviewTeamFounder() => whileKekFixed(() async {
    _ensureUnlocked();
    final userId = _userId!;
    final generation = _lockGeneration;
    final local = await _loadTeamLog(replacingUnreadableTrust: true);
    if (!isUnlocked || _userId != userId || _lockGeneration != generation) {
      throw const VaultLockedMeanwhile();
    }
    if (local == null) throw TeamLogMismatch('has no downloaded founder');
    return (
      userId: userId,
      genesis: local.team.genesisHash,
      generation: generation,
    );
  });

  Future<void> confirmTeamFounder(
    ({String userId, String genesis, int generation}) review,
    String fingerprint,
  ) => whileKekFixed(() async {
    void checkSession() {
      if (!isUnlocked ||
          _userId != review.userId ||
          _lockGeneration != review.generation) {
        throw const VaultLockedMeanwhile();
      }
    }

    checkSession();
    final expected = fingerprint.trim().toLowerCase();
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(expected)) {
      throw TeamLogMismatch(
        'requires an independent 64-character founder fingerprint',
      );
    }
    final local = await _loadTeamLog(replacingUnreadableTrust: true);
    checkSession();
    if (local == null || local.team.genesisHash != review.genesis) {
      throw TeamLogMismatch('changed since the founder review');
    }
    final matches = teamFounderLineage(local).keys.any(
      (pair) =>
          _crypto.computeFingerprint(
            TeamLog.fromHex(pair.$1),
            TeamLog.fromHex(pair.$2),
          ) ==
          expected,
    );
    if (!matches)
      throw TeamLogMismatch(
        'does not match the independent founder fingerprint',
      );
    await confirmTeamGenesis(
      review.userId,
      review.genesis,
      beforeWrite: checkSession,
      replaceUnreadable: true,
    );
    checkSession();
    // Reopen already held ciphertext without resetting the checkpoint or queue.
    await reloadData();
    checkSession();
  });

  bool verifyEd25519(
    Uint8List signature,
    Uint8List message,
    Uint8List publicKey,
  ) => _crypto.verifyDetached(
    signature: signature,
    message: message,
    publicKey: publicKey,
  );

  Future<void> assertTrustedTeamWrites(
    List<Map<String, dynamic>> writes, {
    Map<String, Map<String, dynamic>>? heldRows,
  }) async {
    if (_userId == null) return;
    final confirmed = await readConfirmedTeamGenesis(_userId!);
    requireTrustedTeamWrites(
      teamLog,
      confirmed,
      _userId!,
      _signingPublicKey == null ? null : TeamLog.toHex(_signingPublicKey!),
      _encryptionPublicKey == null
          ? null
          : TeamLog.toHex(_encryptionPublicKey!),
      writes,
      heldRows ??
          {
            for (final row in await _db.getAllObjects())
              row['id'] as String: row,
          },
    );
  }

  /// Before a folder or item this account wrote is stored to be sent: what
  /// the log refuses is not queued (the server would refuse it for good).
  /// [extraRows] are rows written with it (a new key of its own).
  Future<void> _assertTeamLogAllows({
    required String id,
    required String objectType,
    required String? parentRef,
    required Uint8List payload,
    int isDeleted = 0,
    List<Map<String, dynamic>> extraRows = const [],
  }) async {
    final refusal = teamLogRefusal;
    if (refusal != null) {
      // INV-7: a refused log refuses the team, never a write in the personal
      // tree (which holds no team folder), from and to.
      final tree = _personalTree();
      bool personal(String? parent) =>
          parent == null ? _nodes[id]?.personal == true : tree.contains(parent);
      final held = await _db.getObject(id);
      if (personal(parentRef) &&
          (held == null || personal(held['parent_ref'] as String?))) {
        return;
      }
      throw refusal;
    }
    final team = teamLog?.team;
    requireConfirmedGenesis(
      await readConfirmedTeamGenesis(_userId!),
      team?.genesisHash,
    );
    if (team == null) return;
    final rows = {
      for (final r in [...await _db.getAllObjects(), ...extraRows])
        r['id'] as String: r,
    };
    final write = <String, dynamic>{
      'id': id,
      'object_type': objectType,
      'parent_ref': parentRef,
      'payload': payload,
      'is_deleted': isDeleted,
      'signer_id': _userId,
    };
    await assertTrustedTeamWrites([write], heldRows: rows);
    final refused = teamLogWriteRefusal(team, _userId!, write, rows);
    if (refused != null) throw TeamLogRefused(refused);
  }

  /// Create a new folder node. [keepId]: an unsent folder put back under
  /// the id it had (reapplyUnsentChanges).
  Future<VaultNode> createNode({
    required String name,
    String? icon,
    required String parentRef,
    String? keepId,
  }) => whileKekFixed(() async {
    _ensureUnlocked();
    if (keepId == null) await _requireWithinDepth(parentRef);

    final id = keepId ?? _generateId();
    final dekId = _writeDekId(parentRef);
    final dek = _deks[dekId]!;

    final meta = {'name': name};
    if (icon != null) meta['icon'] = icon;

    final payload = _crypto.encryptEnvelope(
      meta,
      dek,
      dekId,
      id,
      1,
      BlobKind.nodeMeta,
    );
    await _assertTeamLogAllows(
      id: id,
      objectType: 'node',
      parentRef: parentRef,
      payload: payload,
    );
    final payloadHash = _crypto.sha256Hex(payload);

    final signature = _crypto.signSyncObject(
      id: id,
      objectType: 'node',
      parentRef: parentRef,
      targetUserId: null,
      isDeleted: 0,
      version: 1,
      payloadHashHex: payloadHash,
      signingSecretKey: _signingSecretKey!,
    );

    if (_folderGetsOwnKey(parentRef)) await _queueFolderKey(id);
    await _db.upsertObject(
      id: id,
      objectType: 'node',
      payload: payload,
      ownerId: _userId,
      parentRef: parentRef,
      version: 1,
      payloadHash: payloadHash,
      clientSignature: signature,
      queued: true,
    );

    final node = VaultNode(
      id: id,
      name: name,
      icon: icon,
      parentRef: parentRef,
      version: 1,
      dekId: dekId,
    );
    _nodes[id] = node;
    return node;
  });

  /// RC1 #530: a new folder gets a key of its own where the desktop's does
  /// (VaultCRUD.create_node): outside a personal tree and the team folders,
  /// made by an admin of the team log. Under its parent's key the desktop
  /// could not share it ("This folder has no key of its own to share").
  bool _folderGetsOwnKey(String parentRef) {
    if (teamLogRefusal != null) return false;
    final team = teamLog?.team;
    final seen = <String>{};
    String? nodeId = parentRef;
    while (nodeId != null && nodeId.isNotEmpty && seen.add(nodeId)) {
      final node = _nodes[nodeId];
      if (node == null || node.personal) return false;
      if (team != null && TeamLog.isTeamFolder(team, nodeId)) return false;
      nodeId = node.parentRef;
    }
    // Without the team's log the role is not known yet: a phone that joins
    // by invitation is a member, whose folder key the server never takes.
    return team != null && TeamLog.isAdmin(team, _userId!);
  }

  /// A new key for folder [folderId], wrapped under the KEK and queued (the
  /// push sends keys first); what is made in the folder is sealed under it.
  /// R13 i9: a folder an import puts back keeps the key the team log names for
  /// it. The server took no other, and no other device got the named one.
  Future<void> _queueFolderKey(String folderId) async {
    final team = teamLog?.team;
    final named = team == null ? null : TeamLog.currentKey(team, folderId);
    final dek = _deks[named] ?? _crypto.generateDEK();
    final dekId = _deks.containsKey(named) ? named! : _generateId();
    final wrapped = _crypto.wrapDEK(dek, dekId, _kek!, _kekDekId!);
    final payloadHash = _crypto.sha256Hex(wrapped);
    await _db.upsertObject(
      id: dekId,
      objectType: 'dek',
      payload: wrapped,
      ownerId: _userId,
      parentRef: folderId,
      version: 1,
      payloadHash: payloadHash,
      clientSignature: _crypto.signSyncObject(
        id: dekId,
        objectType: 'dek',
        parentRef: folderId,
        targetUserId: null,
        isDeleted: 0,
        version: 1,
        payloadHashHex: payloadHash,
        signingSecretKey: _signingSecretKey!,
      ),
      queued: true,
    );
    if (dekId != named) _holdNewKey(dekId, dek);
    _folderDekIds[folderId] = dekId;
  }

  /// Create a personal folder with its own DEK — no admin envelope.
  ///
  /// Only the creating user can decrypt entries in this folder.
  /// Admin sees encrypted blobs but cannot read contents.
  Future<VaultNode> createPersonalFolder({required String name}) =>
      whileKekFixed(() => _createPersonalFolder(name));

  Future<VaultNode> _createPersonalFolder(String name) async {
    _ensureUnlocked();

    // 1. Generate a personal DEK (separate from root DEK)
    final personalDekBytes = _crypto.generateDEK();
    final personalDekId = _generateId();
    final wrappedDek = _crypto.wrapDEK(
      personalDekBytes,
      personalDekId,
      _kek!,
      _kekDekId!,
    );
    final dekPayloadHash = _crypto.sha256Hex(wrappedDek);

    final dekSignature = _crypto.signSyncObject(
      id: personalDekId,
      objectType: 'dek',
      parentRef: null,
      targetUserId: null,
      isDeleted: 0,
      version: 1,
      payloadHashHex: dekPayloadHash,
      signingSecretKey: _signingSecretKey!,
    );

    await _db.upsertObject(
      id: personalDekId,
      objectType: 'dek',
      payload: wrappedDek,
      ownerId: _userId,
      version: 1,
      payloadHash: dekPayloadHash,
      clientSignature: dekSignature,
      queued: true,
    );

    _holdNewKey(personalDekId, personalDekBytes);

    // 2. Create the personal folder node, encrypted with the personal DEK
    final id = _generateId();
    // TL7: a personal root, top-level, not below the organisation's root.
    const String? parentRef = null;

    final meta = {'name': name, 'personal': true};
    final payload = _crypto.encryptEnvelope(
      meta,
      personalDekBytes,
      personalDekId,
      id,
      1,
      BlobKind.nodeMeta,
    );
    final payloadHash = _crypto.sha256Hex(payload);

    final signature = _crypto.signSyncObject(
      id: id,
      objectType: 'node',
      parentRef: parentRef,
      targetUserId: null,
      isDeleted: 0,
      version: 1,
      payloadHashHex: payloadHash,
      signingSecretKey: _signingSecretKey!,
    );

    await _db.upsertObject(
      id: id,
      objectType: 'node',
      payload: payload,
      ownerId: _userId,
      parentRef: parentRef,
      version: 1,
      payloadHash: payloadHash,
      clientSignature: signature,
      queued: true,
    );

    final node = VaultNode(
      id: id,
      name: name,
      icon: 'lock',
      parentRef: parentRef,
      version: 1,
      dekId: personalDekId,
      personal: true,
    );
    _nodes[id] = node;
    return node;
  }

  /// Create a new entry.
  ///
  /// Produces ONE vault_object (id = entry id) in the canonical cross-client
  /// wire format (spec §4.1 + §8.2, matching desktop/web):
  ///   payload = u32be(len(metaEnv)) || metaEnv(ENTRY_META=2) || dataEnv(ENTRY_DATA=3)
  ///   metaEnv over {name, tags}; dataEnv over {fields, notes?}
  Future<VaultEntry> createEntry({
    required String parentRef,
    required String name,
    required List<EntryField> fields,
    List<String> tags = const [],
    String? notes,
    String writePolicy = 'owner_only',
    String? keepId,
  }) => whileKekFixed(() async {
    _ensureUnlocked();
    if (keepId == null) await _requireWithinDepth(parentRef);

    final entryId = keepId ?? _generateId();
    final dekId = _writeDekId(parentRef);
    final dek = _deks[dekId]!;

    final metaJson = {'name': name, 'tags': tags};
    final dataJson = {
      'fields': fields.map((f) => f.toJson()).toList(),
      if (notes != null) 'notes': notes,
    };
    final payload = _crypto.encryptEntryPayload(
      metaJson,
      dataJson,
      dek,
      dekId,
      entryId,
      1,
    );
    // Review 526419e #1: never saved if the server can never take it.
    requireSyncablePayload(payload);
    await _assertTeamLogAllows(
      id: entryId,
      objectType: 'entry',
      parentRef: parentRef,
      payload: payload,
    );
    final payloadHash = _crypto.sha256Hex(payload);

    final signature = _crypto.signSyncObject(
      id: entryId,
      objectType: 'entry',
      parentRef: parentRef,
      targetUserId: null,
      isDeleted: 0,
      version: 1,
      payloadHashHex: payloadHash,
      signingSecretKey: _signingSecretKey!,
    );

    await _db.upsertObject(
      id: entryId,
      objectType: 'entry',
      payload: payload,
      ownerId: _userId,
      parentRef: parentRef,
      version: 1,
      payloadHash: payloadHash,
      clientSignature: signature,
      queued: true,
      writePolicy: writePolicy,
    );

    final entry = VaultEntry(
      id: entryId,
      name: name,
      fields: fields,
      tags: tags,
      parentRef: parentRef,
      version: 1,
      notes: notes,
      ownerId: _userId,
      writePolicy: writePolicy,
      dekId: dekId,
    );
    _entries[entryId] = entry;
    return entry;
  });

  /// Read a decrypted entry from the in-memory cache.
  VaultEntry? readEntry(String entryId) {
    _ensureUnlocked();
    return _entries[entryId];
  }

  /// Update an existing entry. [openedOn]: the item the editor opened with
  /// [expectedVersion]; one that says the same under another number (the
  /// sender gave it one) is still that item.
  Future<VaultEntry> updateEntry({
    required String entryId,
    String? name,
    List<EntryField>? fields,
    List<String>? tags,
    String? notes,
    String? writePolicy,
    int? expectedVersion,
    VaultEntry? openedOn,
    ({int version, String? hash})? rebaseOn,
  }) => whileKekFixed(() async {
    _ensureUnlocked();

    final existing = _entries[entryId];
    if (existing == null) throw StateError('Entry not found: $entryId');
    if (!existing.canEdit(_userId, isAdmin)) {
      throw StateError('Entry is read-only');
    }
    if (openedOn == null || !sameEntryContent(existing, openedOn)) {
      ensureEditBase(existing, expectedVersion);
    }

    final updatedName = name ?? existing.name;
    final updatedFields = fields ?? existing.fields;
    final updatedTags = tags ?? existing.tags;
    final updatedNotes = notes ?? existing.notes;
    final updatedPolicy = writePolicy ?? existing.writePolicy;
    // [rebaseOn]: a change out of the file of unsent changes, on the base it had.
    final newVersion = (rebaseOn?.version ?? existing.version) + 1;

    final storedRow = await _db.getObject(entryId);
    // R16-M1: a sync awaited above stored another version: not replaced.
    if (rebaseOn == null && storedRow?['version'] != existing.version) {
      throw StaleEntryEditException(
        entryId,
        expectedVersion: existing.version,
        currentVersion: storedRow?['version'] as int? ?? existing.version,
      );
    }

    final (:dekId, :dek, :held) = await _keyToTypeUnder(existing, storedRow!);

    // The change starts from the item as it lies here, opened whole: what
    // another program wrote into it and the phone has no name for (the
    // desktop's AI settings and tier, its time of creation, a field's type)
    // stays.
    final (metaJson, dataJson) = await _openedHere(storedRow);
    metaJson
      ..['name'] = updatedName
      ..['tags'] = updatedTags;
    if (metaJson.containsKey('modified_at')) {
      metaJson['modified_at'] = DateTime.now().millisecondsSinceEpoch;
    }
    if (updatedNotes != null) dataJson['notes'] = updatedNotes;
    if (fields != null) {
      dataJson['fields'] = _changedFields(fields, dataJson['fields']);
    }

    final payload = _crypto.encryptEntryPayload(
      metaJson,
      dataJson,
      dek,
      dekId,
      entryId,
      newVersion,
    );
    requireSyncablePayload(payload);
    if (!held) {
      await _assertTeamLogAllows(
        id: entryId,
        objectType: 'entry',
        parentRef: existing.parentRef,
        payload: payload,
      );
    }
    final payloadHash = _crypto.sha256Hex(payload);

    final signature = _crypto.signSyncObject(
      id: entryId,
      objectType: 'entry',
      parentRef: existing.parentRef,
      targetUserId: null,
      isDeleted: 0,
      version: newVersion,
      payloadHashHex: payloadHash,
      signingSecretKey: _signingSecretKey!,
    );

    try {
      await _db.upsertObject(
        id: entryId,
        objectType: 'entry',
        payload: payload,
        ownerId: existing.ownerId ?? _userId,
        parentRef: existing.parentRef,
        version: newVersion,
        // Keep the last server-confirmed sequence: a local edit is not a new
        // never-synced object (see SyncService._computeStateHash).
        commitSeq: storedRow['commit_seq'] as int?,
        payloadHash: payloadHash,
        clientSignature: signature,
        queued: true,
        writePolicy: updatedPolicy,
        accessLevel: storedRow['access_level'] as String?,
        rebaseOn: rebaseOn,
        // R16-M1, for a sync that came in since the row was read above.
        replaces: rebaseOn != null
            ? null
            : (
                version: existing.version,
                hash: storedRow['payload_hash'] as String?,
              ),
      );
    } on StaleRowException catch (e) {
      throw StaleEntryEditException(
        entryId,
        expectedVersion: e.expected,
        currentVersion: e.current ?? e.expected,
      );
    }

    final updated = VaultEntry(
      id: entryId,
      name: updatedName,
      fields: updatedFields,
      tags: updatedTags,
      parentRef: existing.parentRef,
      version: newVersion,
      notes: updatedNotes,
      ownerId: existing.ownerId,
      writePolicy: updatedPolicy,
      accessLevel: existing.accessLevel,
      dekId: dekId,
      tier: existing.tier,
    );
    _entries[entryId] = updated;
    return updated;
  });

  /// The key a change of [existing] is sealed under: the folder's as ever.
  /// While that one is not here, or the team log is refused, what is typed on
  /// goes under the key the unsent change ([row]) already lies under
  /// ([held]): typing waits for nobody's key, and the sender gives it the
  /// right one. Not where others read it now.
  Future<({String dekId, Uint8List dek, bool held})> _keyToTypeUnder(
    VaultEntry existing,
    Map<String, dynamic> row,
  ) async {
    final lies = row['queued'] == 1 ? existing.dekId : null;
    if (lies != null &&
        teamLogRefusal != null &&
        !_personalTree().contains(existing.parentRef)) {
      return _openedWith(row, (_, key) => (dekId: lies, dek: key, held: true));
    }
    try {
      final dekId = _writeDekId(
        existing.parentRef,
        existingDekId: existing.dekId,
        existingParentRef: existing.parentRef,
      );
      return (dekId: dekId, dek: _deks[dekId]!, held: false);
    } catch (_) {
      // (Its folder may not open now, so the rows say where it lies.)
      final team = teamLog?.team;
      final folder = team == null
          ? null
          : teamFolderAbove(
              {
                for (final row in await _db.getObjectsByType('node'))
                  row['id'] as String: row,
              },
              team,
              existing.parentRef,
            );
      if (lies == null || folder == null || keyWidens(team!, lies, folder)) {
        rethrow;
      }
      return _openedWith(row, (_, key) => (dekId: lies, dek: key, held: true));
    }
  }

  /// What the folder or item [row] says, opened with [keys]: its meta and, of
  /// an item, the data (older rows are one part). A delete only raises a
  /// row's number: its payload is sealed below it.
  (Map<String, dynamic>, Map<String, dynamic>) _opened(
    Map<String, dynamic> row,
    Map<String, Uint8List> keys,
  ) {
    final payload = row['payload'] as Uint8List;
    final id = row['id'] as String;
    final isEntry = row['object_type'] == 'entry';
    (Map<String, dynamic>, Map<String, dynamic>) at(int version) {
      if (isEntry && _crypto.isCanonicalEntryPayload(payload)) {
        return _crypto.decryptEntryParts(payload, id, version, keys);
      }
      final whole = _crypto.isEncryptedEnvelope(payload)
          ? _crypto.decryptEnvelope(
              payload,
              id,
              version,
              keys,
              expectedBlobKind: isEntry
                  ? BlobKind.entryData
                  : BlobKind.nodeMeta,
            )
          : jsonDecode(utf8.decode(payload)) as Map<String, dynamic>;
      return (
        whole,
        {
          if (isEntry)
            for (final part in const ['fields', 'notes'])
              if (whole.containsKey(part)) part: whole.remove(part),
        },
      );
    }

    final version = row['version'] as int;
    if (row['is_deleted'] != 1) return at(version);
    return _crypto.openTombstone(version, at) ??
        (throw StateError('$id opens at no version up to $version'));
  }

  /// [_opened] with the keys in use and, of a change typed here and not sent,
  /// with each key kept under the name it carries, whatever the log says of
  /// that key today. Kept keys only read: what leaves is sealed with [_deks].
  Future<(Map<String, dynamic>, Map<String, dynamic>)> _openedHere(
    Map<String, dynamic> row,
  ) async => row['queued'] == 1
      ? _openedWith(row, (said, _) => said)
      : _opened(row, _deks);

  /// What this phone's own [row] (an unsent change, the copy it was made on,
  /// a folder it brings back) says, and the key that opened it.
  Future<T> _openedWith<T>(
    Map<String, dynamic> row,
    T Function((Map<String, dynamic>, Map<String, dynamic>) said, Uint8List key)
    use,
  ) async {
    final dekId = _sealedUnder(
      row['object_type'] as String,
      row['payload'] as Uint8List,
    );
    if (dekId == null) return use(_opened(row, const {}), Uint8List(0));
    Object? why;
    for (final key in [?_deks[dekId], ...await _keptKeys(dekId)]) {
      try {
        return use(_opened(row, {dekId: key}), key);
      } catch (e) {
        why = e;
      }
    }
    throw why ?? StateError('The key of ${row['id']} is not on this phone');
  }

  /// The fields as the user left them. A field that was there under the same
  /// key keeps what the phone has no name for (that it is a TOTP seed).
  static List<Map<String, dynamic>> _changedFields(
    List<EntryField> typed,
    Object? held,
  ) {
    final left = [
      for (final f in held is List ? held : const [])
        if (f is Map<String, dynamic>) f,
    ];
    return [
      for (final field in typed)
        {...?_takeFirst(left, (f) => f['key'] == field.key), ...field.toJson()},
    ];
  }

  static T? _takeFirst<T>(List<T> from, bool Function(T) fits) {
    final at = from.indexWhere(fits);
    return at < 0 ? null : from.removeAt(at);
  }

  /// R13 small-ends 2: this phone's change of [objectId], deleted on another
  /// device, goes on the tombstone the server collected ([over]), whose copy
  /// no pull brings. An edit brings the item back.
  Future<void> keepOverCollected(
    String objectId,
    ({int version, String hash}) over,
  ) => whileKekFixed(
    () => _keepBelowRefused(objectId, over.version, (
      folders: const [],
      own: over,
    )),
  );

  /// Conflict "keep mine": this device's change builds on the server version
  /// the dialog named, and the sender puts it on top. Nothing is opened or
  /// sealed here, so it needs no key. False when that is not the version held
  /// aside: the user chose about a copy that is not here.
  Future<bool> keepLocalChange(String objectId, int serverVersion) =>
      whileKekFixed(() async {
        _ensureUnlocked();
        final row = await _db.getObject(objectId);
        if (row == null || row['queued'] != 1) return false;
        // web-p7 review 2 B1: below a folder the pulls refused, or (review 3
        // B3) over a copy of its own they refused, while that record stands
        // (review 3 B1: also once another conflict's Keep put the folder
        // back, which only skips that folder).
        final plan = await keepBelowRefusedPlan(await _db.database, objectId);
        if (plan == null) return _keepOverServerCopy(objectId, serverVersion);
        return _keepBelowRefused(objectId, serverVersion, plan);
      });

  Future<bool> _keepOverServerCopy(String objectId, int serverVersion) async =>
      (await _db.getSyncConflict(objectId))?['server_version'] ==
          serverVersion &&
      await _db.buildOnServerConflictCopy(objectId);

  /// web-p7 review 7 B1: set by SyncService: writes the rows 'Use the
  /// server's version' drops below a refused copy to an export file first
  /// (as the full resync does); the file, or null.
  Future<String?> Function(List<Map<String, dynamic>> rows)? exportBeforeDrop;

  /// The export file of the change 'Use the server's version' dropped last.
  String? lastDropExport;

  /// Conflict "use server version": the verified server copy replaces this
  /// device's change of that one object. False when only a full resync can.
  Future<bool> takeServerVersion(String objectId) async {
    _ensureUnlocked();
    final db = await _db.database;
    // web-p7 review 7 B1: resolved meanwhile (a folder Keep put back, dropped
    // with the change below it that the dialog listed first).
    final current = await _db.getObject(objectId);
    if (current?['queued'] != 1 &&
        await _db.getSyncConflict(objectId) == null) {
      return true;
    }
    // web-p7 review 3 B4: a server copy the pull took and held aside (judged
    // against the copies this phone took, teamLogRefusedPulls) is taken as
    // any, below a refused folder too (an honest edit by another device).
    final held = await _db.getSyncConflict(objectId) == null
        ? await belowRefusedConflict(db, objectId)
        : null;
    if (held != null) {
      // web-p7 review 2 B1: no copy held aside. A new folder or item goes.
      final row = (await _db.getObject(objectId))!;
      if (row['base_version'] == null) {
        await _db.dropNewBelowRefused(objectId);
        await reloadData();
        return true;
      }
      // Review 7 B1, B3: an edit or delete is dropped (the user's choice),
      // exported first, and so is every folder 'Keep my changes' put back
      // for it. The server's copy is one the pulls refused, or below one:
      // it is not taken. Before, this raised KeepMineRequired, and for a
      // member who may not write the tree the server's copy is in (the
      // server refuses Keep for good), or one the log refuses Keep, no way
      // ended synced.
      return _dropBelowRefused(objectId);
    }
    if (!await _db.takeServerConflictCopy(objectId)) return false;
    await dropBelowRefusedConflict(db, objectId);
    await reloadData();
    return true;
  }

  /// web-p7 review 7 B1, B3: [objectId]'s change below a copy the pulls
  /// refused, and the folders Keep put back above it, go back to the copy
  /// held when each was queued (queued_base.dart). False (nothing changed,
  /// the app offers the full resync) when one has none held (queued by an
  /// older Sezam): dropped as it is, it changed the state this phone's
  /// checkpoint counts at the same seq (STATE MISMATCH on the next pull).
  Future<bool> _dropBelowRefused(String objectId) async {
    final db = await _db.database;
    final targets = [...await foldersPutBackAbove(db, objectId), objectId];
    final held = {for (final id in targets) id: await queuedBaseOf(db, id)};
    final export = exportBeforeDrop;
    if (export == null || targets.any((id) => held[id] == null)) return false;
    lastDropExport = await export([
      for (final id in targets) (await _db.getObject(id))!,
    ]);
    for (final id in targets) {
      await _db.dropChangeBelowRefused(id, held[id]!);
    }
    await reloadData();
    return true;
  }

  /// web-p7 review 2 B1, 'Keep mine' of a change below folders the pulls
  /// refused ([plan]: those not put back yet, topmost first, and the copy of
  /// the change itself the pulls refused; the user's choice, never
  /// automatic: a log tail the server held back can make a member's real
  /// move look refused). Each folder goes out again as this phone took it:
  /// the same plaintext, parent and key, one version above the refused copy
  /// and on its (version, hash), only where the log lets this account write
  /// it. (A folder queued here is a delete: the phone moves and renames
  /// nothing, and a folder it made or brought back has no refused copy; the
  /// delete goes on top.) The change goes out behind them, on the refused
  /// copy of itself, if the pulls refused one, else on the copy the pull
  /// held aside, else on its own base (the server's copy is the one it was
  /// made on: only a folder above was forged).
  /// Review 3 B5: every folder it puts back is judged first; one the log
  /// refuses refuses the Keep (TeamLogRefused, named) and nothing is queued.
  /// (The change is judged when it is sent, as any edit.)
  Future<bool> _keepBelowRefused(
    String objectId,
    int serverVersion,
    ({
      List<({String id, int version, String hash})> folders,
      ({int version, String hash})? own,
    })
    plan,
  ) async {
    final db = await _db.database;
    final folders = await _keepWrites(plan);
    for (final (row, over, write) in folders) {
      await noteStateBeforeKeep(
        db,
        row['id'] as String,
        over,
        await _counted(row),
      );
      await write();
    }
    final own = plan.own;
    var kept = true;
    if (own != null) {
      final row = (await _db.getObject(objectId))!;
      await noteStateBeforeKeep(db, objectId, own, await _counted(row));
      await _db.buildOnNamedCopy(objectId, own);
    } else if (await _db.getSyncConflict(objectId) != null) {
      // A server copy the pull took and held aside: kept on top of it.
      kept = await _keepOverServerCopy(objectId, serverVersion);
    }
    await _db.requeueBehind(objectId);
    await dropBelowRefusedConflict(db, objectId);
    return kept;
  }

  /// The folders 'Keep my changes' puts back for [plan] ((its row, the
  /// refused copy, the write) each), each judged by the log first; nothing
  /// written.
  Future<
    List<
      (
        Map<String, dynamic>,
        ({int version, String hash}),
        Future<void> Function(),
      )
    >
  >
  _keepWrites(
    ({
      List<({String id, int version, String hash})> folders,
      ({int version, String hash})? own,
    })
    plan,
  ) async {
    final out =
        <
          (
            Map<String, dynamic>,
            ({int version, String hash}),
            Future<void> Function(),
          )
        >[];
    for (final folder in plan.folders) {
      // (Held here: refusedFoldersAbove walks this phone's rows.)
      final row = (await _db.getObject(folder.id))!;
      final over = (version: folder.version, hash: folder.hash);
      out.add((row, over, await _resealOver(row, over)));
    }
    return out;
  }

  /// What the state hash counts for [row] now (review 3 B2), to keep before
  /// it is built on a copy the pulls refused.
  Future<Map<String, Object?>> _counted(Map<String, dynamic> row) async {
    final db = await _db.database;
    final kept = (await statesBeforeKeep(db))[row['id']];
    final state = kept ?? await countedState(db, row);
    return {
      for (final MapEntry(:key, :value) in state.entries)
        if (key != 'id' && key != 'payload') key: value,
      if (state['payload'] is Uint8List)
        'state_payload_hash': _crypto.sha256Hex(state['payload'] as Uint8List),
    };
  }

  /// [row] (a folder, or a tombstone) sealed and signed again by this
  /// account one version above [over] and on it, as this phone holds it:
  /// judged by the log here, written by the returned call.
  Future<Future<void> Function()> _resealOver(
    Map<String, dynamic> row,
    ({int version, String hash}) over,
  ) async {
    final id = row['id'] as String;
    final type = row['object_type'] as String;
    final parentRef = row['parent_ref'] as String?;
    final deleted = row['is_deleted'] as int? ?? 0;
    final version = over.version + 1;
    var payload = row['payload'] as Uint8List;
    if (deleted == 0) {
      if (type != 'node') throw StateError('Cannot keep $id here');
      final meta = _crypto.decryptEnvelope(
        payload,
        id,
        row['version'] as int,
        _deks,
        expectedBlobKind: BlobKind.nodeMeta,
      );
      // The key it is sealed with here (one a re-key replaced goes out
      // under its successor: rowsToSend).
      final dekId = _crypto.envelopeDekId(payload);
      final dek = _deks[dekId];
      if (dek == null) throw StateError('Cannot keep $id here');
      payload = _crypto.encryptEnvelope(
        meta,
        dek,
        dekId,
        id,
        version,
        BlobKind.nodeMeta,
      );
    }
    await _assertTeamLogAllows(
      id: id,
      objectType: type,
      parentRef: parentRef,
      payload: payload,
      isDeleted: deleted,
    );
    final payloadHash = _crypto.sha256Hex(payload);
    return () => _db.upsertObject(
      id: id,
      objectType: type,
      payload: payload,
      ownerId: row['owner_id'] as String?,
      parentRef: parentRef,
      targetUserId: row['target_user_id'] as String?,
      version: version,
      commitSeq: row['commit_seq'] as int?,
      isDeleted: deleted,
      payloadHash: payloadHash,
      clientSignature: _crypto.signSyncObject(
        id: id,
        objectType: type,
        parentRef: parentRef,
        targetUserId: row['target_user_id'] as String?,
        isDeleted: deleted,
        version: version,
        payloadHashHex: payloadHash,
        signingSecretKey: _signingSecretKey!,
      ),
      queued: true,
      writePolicy: row['write_policy'] as String?,
      accessLevel: row['access_level'] as String?,
      rebaseOn: over,
    );
  }

  /// This account's signing keys: today's, each the trusted team log names
  /// for it, and [accountKeyRing] (the rotation chain
  /// [SyncService.ownSigningKeyRing] verified). Review 13 of 06c2adf (4).
  Future<List<Uint8List>> accountSigningKeys({
    List<Uint8List> accountKeyRing = const [],
  }) async {
    final userId = _userId;
    final logTrusted =
        userId != null &&
        teamLog != null &&
        teamLogRefusal == null &&
        localTeamLogTrusted(
          teamLog,
          await readConfirmedTeamGenesis(userId),
          userId,
          _signingPublicKey == null ? null : bytesToHex(_signingPublicKey!),
          _encryptionPublicKey == null
              ? null
              : bytesToHex(_encryptionPublicKey!),
        );
    return [
      ?_signingPublicKey,
      if (logTrusted) ...SyncService.logMemberSigningKeys(teamLog!, userId),
      ...accountKeyRing,
    ];
  }

  /// Re-apply exported unsent changes on top of the current vault (lockout
  /// review M4): new folders and entries are created again, edited entries
  /// get the exported content as a new version on the server version it was
  /// made on, so a newer server copy is a conflict on the next push (a copy
  /// when the live entry has unsent edits of its own or the export has no
  /// base; see [planUnsentReapply]). What is already in the vault is not added twice, so
  /// the same export can be imported again. All of it stays dirty for the
  /// next push. Keys created in the export (e.g. a new personal folder's
  /// DEK) are only used to read it.
  ///
  /// Review 13 of 06c2adf (4): a file saved before the account rotated its
  /// identity is signed by an earlier key. Such a key counts when the trusted
  /// team log names it for this account, or [accountKeyRing] does (the
  /// rotation chain [SyncService.ownSigningKeyRing] verified). What comes
  /// back is written again here, so it is signed with today's key.
  Future<UnsentReapplyResult> reapplyUnsentChanges(
    List<Map<String, dynamic>> objects, {
    Map<String, String> keys = const {},
    List<Uint8List> accountKeyRing = const [],
  }) async {
    _ensureUnlocked();
    final accountKeys = await accountSigningKeys(
      accountKeyRing: accountKeyRing,
    );
    final readDeks = Map<String, Uint8List>.of(_deks);
    // R11-P0-3: the keys the file carries ([keysForExport]), under the KEK.
    // A team key the verified log lets this account hold is held again (the
    // restored server lost its envelope, a full resync put the log's record
    // back): the item is written under the folder's current key, which the
    // file alone still has. It goes among the kept keys.
    final team = teamLog?.team;
    // R12-N7: a file saved before a password change is sealed under a
    // former KEK; what it opens is kept under the current one.
    final former = await _formerKeks();
    try {
      for (final MapEntry(key: dekId, value: wrapped) in keys.entries) {
        if (readDeks.containsKey(dekId)) continue;
        var dek = _crypto.unwrapDEKOrNull(wrapped, _kek!, dekId);
        for (final kek in former) {
          dek ??= _crypto.unwrapDEKOrNull(wrapped, kek, dekId);
        }
        if (dek == null) continue; // another account's file
        readDeks[dekId] = dek;
        if (team != null &&
            teamLogRefusal == null &&
            TeamLog.mayHoldKey(team, _userId!, dekId)) {
          _deks[dekId] = dek;
          _openedBy[dekId] = 'import';
          await _keepKey(await _db.database, dekId, dek, 'import', team);
        }
      }
      for (final object in objects) {
        if (object['object_type'] != 'dek' ||
            readDeks.containsKey(object['id'])) {
          continue;
        }
        final payload = base64Decode(object['payload'] as String);
        for (final kek in [_kek!, ...former]) {
          try {
            readDeks[object['id'] as String] = _crypto.unwrapDEK(
              payload,
              kek,
              object['id'] as String,
              version: object['version'] as int,
            );
            break;
          } catch (_) {
            // Another user's wrap or a damaged one: its objects stay unread.
          }
        }
      }
    } finally {
      for (final kek in former) {
        _crypto.zeroize(kek);
      }
    }
    // A key the resync no longer holds (a retired one the server lost),
    // kept with the text.
    for (final object in objects) {
      final type = object['object_type'];
      if ((type != 'node' && type != 'entry') || object['is_deleted'] == 1) {
        continue;
      }
      final payload = base64Decode(object['payload'] as String);
      final String dekId;
      if (type == 'entry' && _crypto.isCanonicalEntryPayload(payload)) {
        dekId = _crypto.entryPayloadDekId(payload);
      } else if (_crypto.isEncryptedEnvelope(payload)) {
        dekId = _crypto.envelopeDekId(payload);
      } else {
        continue;
      }
      if (readDeks.containsKey(dekId)) continue;
      final kept = (await _keptKeys(dekId)).firstOrNull;
      if (kept != null) readDeks[dekId] = kept;
    }

    // A row with unsent edits of its own is not a server-confirmed state,
    // even though it keeps its old base (capability review run 55).
    final rows = {
      for (final row in await _db.getObjectsByType('entry'))
        row['id'] as String: row,
    };
    final plan = planUnsentReapply(
      objects,
      liveNodeIds: {
        for (final n in _nodes.values)
          if (!n.isDeleted) n.id,
      },
      liveEntryBases: liveEntryConfirmedBases([
        for (final e in _entries.values)
          if (!e.isDeleted && rows[e.id] != null) rows[e.id]!,
      ]),
      signed: (object) => _signedByThisAccount(object, accountKeys),
    );
    final newIds = <String, String>{};
    String parentFor(String? exported) {
      if (exported != null && newIds.containsKey(exported)) {
        return newIds[exported]!;
      }
      final live = exported == null ? null : _nodes[exported];
      if (live != null && !live.isDeleted) return live.id;
      return _rootNodeId!;
    }

    // Manual stateful-phone 46855934415 (R19): an unsent folder or entry no
    // server copy and no tombstone holds goes back under its own id, as the
    // desktop's full resync keeps it; under a new id its first write was
    // gone on every device.
    Future<String?> unknownId(String id) async =>
        _nodes[id] == null &&
            _entries[id] == null &&
            await _db.getObject(id) == null
        ? id
        : null;

    var applied = 0;
    var alreadyPresent = 0;
    final notApplied = <String>[];
    try {
      for (final step in plan) {
        final object = step.object;
        final type = object['object_type'] as String;
        if (step.action == UnsentAction.skip) {
          notApplied.add('$type ${step.id}: ${step.reason}');
          continue;
        }
        final payload = base64Decode(object['payload'] as String);
        final version = object['version'] as int;
        try {
          if (step.action == UnsentAction.createNode) {
            final meta = _crypto.decryptEnvelope(
              payload,
              step.id,
              version,
              readDeks,
              expectedBlobKind: BlobKind.nodeMeta,
            );
            final name = meta['name'] as String? ?? 'Recovered folder';
            final personal = meta['personal'] == true;
            final String? parentRef = personal
                ? null // TL7: a personal root
                : parentFor(object['parent_ref'] as String?);
            // Importing the same export again reuses what it created.
            final existing = _nodes.values.where(
              (n) =>
                  !n.isDeleted &&
                  n.parentRef == parentRef &&
                  n.name == name &&
                  n.personal == personal,
            );
            if (existing.isNotEmpty) {
              newIds[step.id] = existing.first.id;
              alreadyPresent++;
              continue;
            }
            final node = personal
                ? await createPersonalFolder(name: name)
                : await createNode(
                    name: name,
                    icon: meta['icon'] as String?,
                    parentRef: parentRef!,
                    keepId: await unknownId(step.id),
                  );
            newIds[step.id] = node.id;
          } else {
            final json = _crypto.isCanonicalEntryPayload(payload)
                ? _crypto.decryptEntryPayload(
                    payload,
                    step.id,
                    version,
                    readDeks,
                  )
                : _crypto.decryptEnvelope(
                    payload,
                    step.id,
                    version,
                    readDeks,
                    expectedBlobKind: BlobKind.entryData,
                  );
            final exported = VaultEntry.fromJson(step.id, json);
            final live = _entries[step.id];
            if (live != null && sameEntryContent(live, exported)) {
              alreadyPresent++;
              continue;
            }
            if (step.action == UnsentAction.updateEntry) {
              await updateEntry(
                entryId: step.id,
                name: exported.name,
                fields: exported.fields,
                tags: exported.tags,
                notes: exported.notes,
              );
            } else if (step.action == UnsentAction.updateOnItsBase) {
              // The server copy becomes the conflict shadow, the edit stays
              // on the version it was made on: the state a pull leaves.
              final serverRow = (await _db.getObject(step.id))!;
              final edited = await updateEntry(
                entryId: step.id,
                name: exported.name,
                fields: exported.fields,
                tags: exported.tags,
                notes: exported.notes,
                rebaseOn: entryBase(object),
              );
              await _db.holdServerCopyAside(
                serverRow,
                localVersion: edited.version,
              );
            } else {
              final parentRef = parentFor(object['parent_ref'] as String?);
              final name = step.action == UnsentAction.copyEntry
                  ? '${exported.name} (unsent copy)'
                  : exported.name;
              if (_entries.values.any(
                (e) =>
                    !e.isDeleted &&
                    e.parentRef == parentRef &&
                    sameEntryContent(e, exported, asName: name),
              )) {
                alreadyPresent++;
                continue;
              }
              await createEntry(
                parentRef: parentRef,
                name: name,
                fields: exported.fields,
                tags: exported.tags,
                notes: exported.notes,
                // R11-P1-3: not the file's (no signature covers it).
                writePolicy: 'owner_only',
                keepId: step.action == UnsentAction.copyEntry
                    ? null
                    : await unknownId(step.id),
              );
            }
          }
          applied++;
        } catch (_) {
          notApplied.add('$type ${step.id}: cannot be read or written here');
        }
      }
    } finally {
      for (final entry in readDeks.entries) {
        if (!_deks.containsKey(entry.key)) _crypto.zeroize(entry.value);
      }
    }
    return UnsentReapplyResult(
      applied: applied,
      alreadyPresent: alreadyPresent,
      notApplied: notApplied,
    );
  }

  /// R11-P1-3 (review 11 of de4a8891): an exported row one of this account's
  /// keys [accountKeys] signed over the fields the core's signed message
  /// covers (parent_ref among them), its payload matching the signed hash. An
  /// edited file moved an item to another folder, sealed again under that
  /// folder's key.
  ///
  /// A row of the wrong shape is not one; base64 or hex that does not decode
  /// fails the import with a [FormatException] before anything is written.
  bool _signedByThisAccount(
    Map<String, dynamic> object,
    List<Uint8List> accountKeys,
  ) {
    final signature = object['client_signature'];
    final payload = object['payload'];
    final hash = object['payload_hash'];
    final parentRef = object['parent_ref'];
    final target = object['target_user_id'];
    final deleted = object['is_deleted'] ?? 0;
    if (accountKeys.isEmpty ||
        signature is! String ||
        signature.length != 128 ||
        payload is! String ||
        hash is! String ||
        parentRef is! String? ||
        target is! String? ||
        deleted is! int) {
      return false;
    }
    if (_crypto.sha256Hex(base64Decode(payload)) != hash.toLowerCase()) {
      return false;
    }
    final message = _crypto.buildSyncSignatureData(
      id: object['id'] as String,
      objectType: object['object_type'] as String,
      parentRef: parentRef,
      targetUserId: target,
      isDeleted: deleted,
      version: object['version'] as int,
      payloadHashHex: hash,
    );
    final sig = hexToBytes(signature);
    return accountKeys.any(
      (pk) => _crypto.verifyDetached(
        signature: sig,
        message: message,
        publicKey: pk,
      ),
    );
  }

  bool get _isMember => teamLog != null && !isAdmin;

  /// R13 phone-check: a member who registered on the page has no root (the
  /// page makes one only in a vault without any folder, and a member is sent
  /// the organisation's): their phone could never join. They get the one a
  /// member who registers on a phone or desktop has.
  Future<void> _makeRoot() async {
    await createRootDEK();
    await _createRootNode();
  }

  /// This account's roots here; more than one only until [settleRoot].
  Future<List<Map<String, dynamic>>> _ownRoots() async => [
    for (final row in await _db.getObjectsByType('node'))
      if (_nodes[row['id']] case VaultNode(parentRef: null, personal: false))
        if (isOwnRow(row, _userId)) row,
  ];

  /// A full resync ran on this phone: a root missing here since was lost in it.
  static const fullResyncSetting = 'full_resync_ran';

  /// R13 phone-check, one root per account: does the server lack this
  /// member's root as far as this phone knows (made on joining, put back by a
  /// full resync, or gone in one the app was killed in)? SyncService then
  /// pulls before it sends anything, and [settleRoot] decides. A phone that
  /// never held a root makes one on joining only ([addCarriedItems]).
  Future<bool> rootIsUnsent() async {
    if (!_isMember) return false;
    final roots = await _ownRoots();
    if (roots.isEmpty) return await _db.getSetting(fullResyncSetting) != null;
    return roots.any((r) => r['base_version'] == null);
  }

  /// After that pull: another device of theirs may have made the account's
  /// root first. This phone's then gives way, as on the desktop (sync_pull.py
  /// _adopt_server_root): it goes when nothing is in it, else it becomes the
  /// personal folder 'Personal' with all it holds. Sent beside the other, it
  /// was a second root for good and neither device showed the other's folders.
  Future<void> settleRoot() async {
    final roots = await _ownRoots();
    if (roots.isEmpty) return _makeRoot();
    if (roots.every((r) => r['base_version'] == null)) return;
    final held = await _db.getAllObjects();
    for (final row in roots.where((r) => r['base_version'] == null)) {
      final id = row['id'] as String;
      final dekId = _nodes[id]!.dekId!;
      if (held.every((r) => r['parent_ref'] != id)) {
        await _db.dropUnsent([id, dekId]);
        continue;
      }
      final version = (row['version'] as int) + 1;
      final payload = _crypto.encryptEnvelope(
        {'name': 'Personal', 'personal': true},
        _deks[dekId]!,
        dekId,
        id,
        version,
        BlobKind.nodeMeta,
      );
      final payloadHash = _crypto.sha256Hex(payload);
      await _db.upsertObject(
        id: id,
        objectType: 'node',
        payload: payload,
        ownerId: _userId,
        version: version,
        payloadHash: payloadHash,
        clientSignature: _crypto.signSyncObject(
          id: id,
          objectType: 'node',
          parentRef: null,
          targetUserId: null,
          isDeleted: 0,
          version: version,
          payloadHashHex: payloadHash,
          signingSecretKey: _signingSecretKey!,
        ),
        queued: true,
      );
    }
    await reloadData();
  }

  /// Add the folders and entries of another vault (this device's own vault
  /// before it joined an account) to this one, written again under this
  /// vault's keys. [fromRootId] is that vault's root: its items land in this
  /// root. A folder or entry already here (same parent and content) is
  /// reused, so a retry does not add it twice. Returns the number added.
  Future<int> addCarriedItems({
    required String? fromRootId,
    required List<VaultNode> nodes,
    required List<CarriedEntry> entries,
  }) async {
    _ensureUnlocked();
    if (_isMember && _rootNodeId == null) await _makeRoot();
    final root = _rootNodeId;
    if (root == null) throw StateError('The vault has no root folder');
    final newIds = <String, String>{?fromRootId: root};
    String parentFor(String? ref) => newIds[ref] ?? root;
    var added = 0;
    final pending = [
      for (final n in nodes)
        if (n.id != fromRootId) n,
    ];
    // Parents before children; a folder whose parent is gone lands in root.
    while (pending.isNotEmpty) {
      final ready = pending.firstWhere(
        (n) =>
            newIds.containsKey(n.parentRef) ||
            !pending.any((p) => p.id == n.parentRef),
      );
      pending.remove(ready);
      final parentRef = ready.personal ? root : parentFor(ready.parentRef);
      final existing = _nodes.values.where(
        (n) =>
            !n.isDeleted &&
            n.parentRef == parentRef &&
            n.name == ready.name &&
            n.personal == ready.personal,
      );
      if (existing.isNotEmpty) {
        newIds[ready.id] = existing.first.id;
        continue;
      }
      final node = ready.personal
          ? await createPersonalFolder(name: ready.name)
          : await createNode(
              name: ready.name,
              icon: ready.icon,
              parentRef: parentRef,
            );
      newIds[ready.id] = node.id;
      added++;
    }
    for (final item in entries) {
      final parentRef = parentFor(item.parentRef);
      final carried = item.entry;
      if (_entries.values.any(
        (e) =>
            !e.isDeleted &&
            e.parentRef == parentRef &&
            sameEntryContent(e, carried),
      )) {
        continue;
      }
      await whileKekFixed(() => _writeCarriedEntry(parentRef, item));
      added++;
    }
    return added;
  }

  /// Every live entry of this vault with its complete payload, for a join to
  /// carry (review 688edcb: the model-only copy dropped the tier, field
  /// extras and anything a newer client keeps). Throws when a live folder or
  /// entry cannot be read, so the join refuses instead of dropping it.
  Future<List<CarriedEntry>> carriedEntries() async {
    _ensureUnlocked();
    for (final row in await _db.getObjectsByType('node')) {
      if ((row['is_deleted'] as int? ?? 0) == 0 &&
          !_nodes.containsKey(row['id'])) {
        throw StateError('Folder ${row['id']} cannot be read');
      }
    }
    final carried = <CarriedEntry>[];
    for (final row in await _db.getObjectsByType('entry')) {
      if ((row['is_deleted'] as int? ?? 0) == 1) continue;
      final id = row['id'] as String;
      final payload = row['payload'] as Uint8List;
      final version = row['version'] as int;
      Map<String, dynamic> meta;
      Map<String, dynamic> data;
      try {
        if (_crypto.isCanonicalEntryPayload(payload)) {
          (meta, data) = _crypto.decryptEntryParts(payload, id, version, _deks);
        } else {
          final json = _crypto.isEncryptedEnvelope(payload)
              ? _crypto.decryptEnvelope(
                  payload,
                  id,
                  version,
                  _deks,
                  expectedBlobKind: BlobKind.entryData,
                )
              : jsonDecode(utf8.decode(payload)) as Map<String, dynamic>;
          meta = {
            for (final key in const ['name', 'tags', 'tier'])
              if (json.containsKey(key)) key: json[key],
          };
          data = {
            for (final e in json.entries)
              if (!meta.containsKey(e.key)) e.key: e.value,
          };
        }
      } catch (_) {
        throw StateError('Entry $id cannot be read');
      }
      carried.add(
        CarriedEntry(
          parentRef: row['parent_ref'] as String?,
          meta: meta,
          data: data,
          writePolicy: row['write_policy'] as String? ?? 'owner_only',
        ),
      );
    }
    return carried;
  }

  /// A carried entry written as a new entry of this vault: its payload as it
  /// was, and a tier-2 entry under a new DEK of its own (as desktop keeps it).
  Future<void> _writeCarriedEntry(String parentRef, CarriedEntry item) async {
    final entryId = _generateId();
    String dekId;
    Uint8List dek;
    Future<void> Function()? storeOwnKey;
    if (item.tier == 2) {
      dek = _crypto.generateDEK();
      dekId = _generateId();
      final ownKeyId = dekId;
      final ownKey = dek;
      final wrapped = _crypto.wrapDEK(dek, dekId, _kek!, _kekDekId!);
      final wrappedHash = _crypto.sha256Hex(wrapped);
      storeOwnKey = () async {
        await _db.upsertObject(
          id: ownKeyId,
          objectType: 'dek',
          payload: wrapped,
          ownerId: _userId,
          version: 1,
          payloadHash: wrappedHash,
          clientSignature: _crypto.signSyncObject(
            id: ownKeyId,
            objectType: 'dek',
            parentRef: null,
            targetUserId: null,
            isDeleted: 0,
            version: 1,
            payloadHashHex: wrappedHash,
            signingSecretKey: _signingSecretKey!,
          ),
          queued: true,
        );
        _holdNewKey(ownKeyId, ownKey);
      };
    } else {
      dekId = _writeDekId(parentRef);
      dek = _deks[dekId]!;
    }
    final payload = _crypto.encryptEntryPayload(
      item.meta,
      item.data,
      dek,
      dekId,
      entryId,
      1,
    );
    await _assertTeamLogAllows(
      id: entryId,
      objectType: 'entry',
      parentRef: parentRef,
      payload: payload,
      extraRows: [
        if (storeOwnKey != null)
          {
            'id': dekId,
            'object_type': 'dek',
            'parent_ref': null,
            'signer_id': _userId,
          },
      ],
    );
    await storeOwnKey?.call();
    final payloadHash = _crypto.sha256Hex(payload);
    await _db.upsertObject(
      id: entryId,
      objectType: 'entry',
      payload: payload,
      ownerId: _userId,
      parentRef: parentRef,
      version: 1,
      payloadHash: payloadHash,
      clientSignature: _crypto.signSyncObject(
        id: entryId,
        objectType: 'entry',
        parentRef: parentRef,
        targetUserId: null,
        isDeleted: 0,
        version: 1,
        payloadHashHex: payloadHash,
        signingSecretKey: _signingSecretKey!,
      ),
      queued: true,
      writePolicy: item.writePolicy,
    );
    _entries[entryId] = VaultEntry.fromJson(
      entryId,
      {...item.meta, ...item.data},
      parentRef: parentRef,
      ownerId: _userId,
      writePolicy: item.writePolicy,
      dekId: dekId,
    );
  }

  /// Brings back a folder another device deleted while this phone created or
  /// edited an item in it (desktop sync_state._revive_folders_of_unsent; the
  /// conformance scenario offline_write_under_deleted_folder). The server
  /// refuses an item below a deleted folder, so without this the item stayed
  /// queued for good. The folder comes back one version above its tombstone
  /// (whose blob is sealed at a version below it) and is sent ahead of the
  /// item. Returns the folders brought back.
  Future<List<String>> reviveFoldersOfUnsent() => whileKekFixed(() async {
    _ensureUnlocked();
    final revived = <String>[];
    final refused = <String>{};
    // Review f474fc4 R18-H3 (goal #514): the folders this phone cannot open;
    // Settings names the work queued in them and offers to drop it.
    final unopened = <String>{};
    for (var level = 0; level < 64; level++) {
      final rows = [
        for (final row in await _db.deletedFoldersWithUnsentWork())
          if (!refused.contains(row['id'])) row,
      ];
      if (rows.isEmpty) break;
      // Runs right after the pull's commit: the keys it brought (a re-key's
      // new generation) are not loaded yet.
      if (level == 0) await _loadDEKs();
      // docs/CORE_UNIFICATION.md U7e: which come back, at which version
      // (above every version this phone sent too, R16-Z SM18), is the
      // core's (core/src/revive.rs).
      final byId = {for (final row in rows) row['id'] as String: row};
      final due =
          syncCore('revive_folders', {
                'work_in': byId.keys.toList(),
                'deleted': [
                  for (final row in rows)
                    {
                      'id': row['id'],
                      'version': row['version'],
                      'sent': await _db.highestSentVersion(row['id'] as String),
                    },
                ],
              })
              as List;
      for (final revive in due.cast<Map>()) {
        final row = byId[revive['id'] as String]!;
        final id = row['id'] as String;
        final payload = row['payload'] as Uint8List;
        final parentRef = row['parent_ref'] as String?;
        // Review c78fd19 (medium): runs after the pull's checkpoint is
        // stored, so a folder this phone could not open threw on every later
        // pull too. It stays deleted now; the push reports the item.
        if (!_crypto.isEncryptedEnvelope(payload)) {
          refused.add(id);
          unopened.add(id);
          continue;
        }
        final sealedWith = _crypto.envelopeDekId(payload);
        // A tombstone sealed with a key a re-key replaced since (it is among
        // the kept keys, as the unsent work below it needed it): the folder
        // comes back under the folder's current key.
        final team = teamLog?.team;
        Map<String, dynamic>? meta;
        try {
          meta = await _openedWith(row, (said, _) => said.$1);
        } catch (_) {
          meta = null; // named below
        }
        var dekId = sealedWith;
        if (meta != null && team != null) {
          final to =
              (syncCore('reseal_targets', {
                            'team': syncCoreTeam(
                              team,
                              _userId ?? '',
                              keys: [sealedWith],
                            ),
                            'held': _deks.keys.toList(),
                            'keys': [sealedWith],
                          })
                          as List)
                      .first
                  as Map;
          if (to['send'] == 'reseal') dekId = to['key'] as String;
        }
        final dek = _deks[dekId];
        if (meta == null || dek == null) {
          refused.add(id);
          unopened.add(id);
          continue;
        }
        final version = revive['version'] as int;
        final sealed = _crypto.encryptEnvelope(
          meta,
          dek,
          dekId,
          id,
          version,
          BlobKind.nodeMeta,
        );
        try {
          await _assertTeamLogAllows(
            id: id,
            objectType: 'node',
            parentRef: parentRef,
            payload: sealed,
          );
        } on TeamLogRefused {
          refused.add(id); // stays deleted; the push reports the item
          continue;
        }
        final payloadHash = _crypto.sha256Hex(sealed);
        await _db.reviveFolder(
          id,
          payload: sealed,
          version: version,
          payloadHash: payloadHash,
          clientSignature: _crypto.signSyncObject(
            id: id,
            objectType: 'node',
            parentRef: parentRef,
            targetUserId: null,
            isDeleted: 0,
            version: version,
            payloadHashHex: payloadHash,
            signingSecretKey: _signingSecretKey!,
          ),
        );
        revived.add(id);
      }
    }
    unopenedDeletedFolders = unopened.toList();
    return revived;
  });

  /// Folders another device deleted, sealed with a key this phone cannot
  /// open, holding work this phone has not sent (the last pull's revive).
  List<String> unopenedDeletedFolders = const [];

  /// Review f474fc4 R18-H3 (goal #514): the way out of the work queued in
  /// [unopenedDeletedFolders] (the desktop's 'sezam discard-unopened'). No
  /// one can bring such a folder back and this phone can neither send nor
  /// read what it holds. Returns how many queued writes were dropped.
  Future<int> discardWorkInUnopenedFolders() => whileKekFixed(() async {
    _ensureUnlocked();
    final dropped = await _db.discardWorkInFolders(unopenedDeletedFolders);
    unopenedDeletedFolders = const [];
    await reloadData();
    return dropped;
  });

  Future<void> _softDeleteObject(String id) => whileKekFixed(() async {
    final row = await _db.getObject(id);
    if (row == null || (row['is_deleted'] as int? ?? 0) == 1) return;

    if (await _dropNeverSent(row)) return;
    final db = await _db.database;
    // The bytes and the folder of the copy it was made on (also when it goes
    // above one that is only named here): what was typed since and not sent
    // leaves nowhere with a delete.
    final last = await queuedBaseOf(db, id) ?? row;
    final payload = last['payload']! as Uint8List;
    final parentRef = last['parent_ref'] as String?;
    if (row['object_type'] == 'node' || row['object_type'] == 'entry') {
      await _assertTeamLogAllows(
        id: id,
        objectType: row['object_type'] as String,
        parentRef: parentRef,
        payload: payload,
        isDeleted: 1,
      );
    }
    final gone = _signed({
      ...row,
      'payload': payload,
      'parent_ref': parentRef,
      'is_deleted': 1,
      'version': (row['version'] as int) + 1,
    });
    await _db.softDelete(
      id,
      payload: payload,
      parentRef: parentRef,
      version: gone['version'] as int,
      payloadHash: gone['payload_hash'] as String,
      clientSignature: gone['client_signature'] as Uint8List,
    );
  });

  /// The deleted [row] goes from here if it never left this phone: nothing to
  /// tell the server. Not while something lies in it.
  Future<bool> _dropNeverSent(Map<String, dynamic> row) async {
    final id = row['id'] as String;
    if (row['queued'] != 1 ||
        row['base_version'] != null ||
        row['commit_seq'] != null ||
        (await _db.sentVersions(id)).isNotEmpty) {
      return false;
    }
    final all = await _db.getAllObjects();
    if (all.any((r) => r['parent_ref'] == id && r['object_type'] != 'dek')) {
      return false;
    }
    await _db.dropUnsent([
      id,
      for (final key in all)
        if (key['object_type'] == 'dek' &&
            key['queued'] == 1 &&
            key['base_version'] == null &&
            (key['parent_ref'] == id ||
                (_nodes[id]?.personal == true &&
                    key['id'] == _nodes[id]!.dekId)))
          key['id'] as String,
    ]);
    return true;
  }

  /// [row] with the hash of its payload, signed by this account today.
  Map<String, dynamic> _signed(Map<String, dynamic> row) {
    final payloadHash = _crypto.sha256Hex(row['payload'] as Uint8List);
    return {
      ...row,
      'payload_hash': payloadHash,
      'client_signature': _crypto.signSyncObject(
        id: row['id'] as String,
        objectType: row['object_type'] as String,
        parentRef: row['parent_ref'] as String?,
        targetUserId: row['target_user_id'] as String?,
        isDeleted: row['is_deleted'] as int? ?? 0,
        version: row['version'] as int,
        payloadHashHex: payloadHash,
        signingSecretKey: _signingSecretKey!,
      ),
    };
  }

  /// Soft-delete an entry (tombstone).
  Future<void> deleteEntry(String entryId) async {
    _ensureUnlocked();

    final existing = _entries[entryId];
    if (existing == null) return;
    if (!existing.canEdit(_userId, isAdmin)) {
      throw StateError('Entry is read-only');
    }

    await _softDeleteObject(entryId);
    _entries.remove(entryId);
  }

  /// Soft-delete a node (folder) and all its children.
  Future<void> deleteNode(String nodeId) async {
    _ensureUnlocked();
    // What is in it does not show: the user would delete it unseen.
    if (doesNotOpen(nodeId)) throw StateError(folderDoesNotOpen);

    // Delete all entries in this folder
    final childEntries = _entries.values
        .where((e) => e.parentRef == nodeId)
        .toList();
    for (final entry in childEntries) {
      await deleteEntry(entry.id);
    }

    // Delete all child nodes recursively
    final childNodes = _nodes.values
        .where((n) => n.parentRef == nodeId)
        .toList();
    for (final node in childNodes) {
      await deleteNode(node.id);
    }

    await _softDeleteObject(nodeId);
    _nodes.remove(nodeId);
  }

  // ── Query ──

  /// List all nodes under a parent. TL7: personal roots are listed among
  /// the root's folders, and so are folders below one this account cannot
  /// open (shared from another account's tree), as on the desktop.
  List<VaultNode> listNodes(String? parentId) {
    _ensureUnlocked();
    final atRoot = parentId != null && parentId == _rootNodeId;
    return _nodes.values
        .where(
          (n) =>
              !n.isDeleted &&
              (n.parentRef == parentId ||
                  (atRoot &&
                      (n.parentRef == null
                          ? n.personal
                          : !_nodes.containsKey(n.parentRef)))),
        )
        .toList();
  }

  /// List all entries under a parent node.
  List<VaultEntry> listEntries(String? parentRef) {
    _ensureUnlocked();
    return _entries.values
        .where((e) => e.parentRef == parentRef && !e.isDeleted)
        .toList();
  }

  /// Search entries by name, tags, or field keys/values (in-memory).
  List<VaultEntry> search(String query) {
    _ensureUnlocked();
    if (query.isEmpty) return [];

    final q = query.toLowerCase();
    return _entries.values.where((entry) {
      if (entry.isDeleted) return false;
      if (entry.name.toLowerCase().contains(q)) return true;
      if (entry.tags.any((t) => t.toLowerCase().contains(q))) return true;
      if (entry.fields.any(
        (f) =>
            f.key.toLowerCase().contains(q) ||
            (!f.sensitive && f.value.toLowerCase().contains(q)),
      )) {
        return true;
      }
      return false;
    }).toList();
  }

  /// Get all entries as a flat list (for display).
  List<VaultEntry> get allEntries =>
      _entries.values.where((e) => !e.isDeleted).toList();

  /// Get all nodes as a flat list.
  List<VaultNode> get allNodes =>
      _nodes.values.where((n) => !n.isDeleted).toList();

  // ── DEK management ──

  /// Create a new root DEK and store it (for new vault initialization).
  Future<void> createRootDEK() async {
    _ensureUnlocked();

    final dekBytes = _crypto.generateDEK();
    final dekId = _generateId();
    final wrappedDek = _crypto.wrapDEK(dekBytes, dekId, _kek!, _kekDekId!);
    final payloadHash = _crypto.sha256Hex(wrappedDek);

    final signature = _crypto.signSyncObject(
      id: dekId,
      objectType: 'dek',
      parentRef: null,
      targetUserId: null,
      isDeleted: 0,
      version: 1,
      payloadHashHex: payloadHash,
      signingSecretKey: _signingSecretKey!,
    );

    await _db.upsertObject(
      id: dekId,
      objectType: 'dek',
      payload: wrappedDek,
      ownerId: _userId,
      version: 1,
      payloadHash: payloadHash,
      clientSignature: signature,
      queued: true,
    );

    _holdNewKey(dekId, dekBytes);
    _rootDekId = dekId;
  }

  /// Store a pulled DEK object from the server (already encrypted).
  Future<void> storeDEKObject({
    required String id,
    required Uint8List payload,
    required String ownerId,
    required int version,
    required int commitSeq,
    required String payloadHash,
    Uint8List? clientSignature,
  }) async {
    await _db.upsertObject(
      id: id,
      objectType: 'dek',
      payload: payload,
      ownerId: ownerId,
      version: version,
      commitSeq: commitSeq,
      payloadHash: payloadHash,
      clientSignature: clientSignature,
      queued: false,
    );
  }

  // ── Helpers ──

  /// Reload decrypted data from DB (after a sync pull).
  /// Requires vault to already be unlocked (KEK available).
  Future<void> reloadData() => whileKekFixed(() async {
    _ensureUnlocked();
    try {
      await _loadTeamLogOrRefusal();
      await _loadDEKs();
      await _settleQuestions();
      await _aboveStrangersCopies();
      await _resealOwnSent();
      await _loadDecryptedData();
    } catch (_) {
      lock();
      rethrow;
    }
  });

  /// Where the pulls refused somebody else's copy with the bytes this phone's
  /// goes out with (a delete carries what the server had, and so does his),
  /// this phone's goes above it, and nobody is asked: the server took it for
  /// that one ("already there"), and it stayed unsent. An open question is
  /// about another copy, and the user's.
  Future<void> _aboveStrangersCopies() async {
    final db = await _db.database;
    for (final row in await _db.getDirtyObjects()) {
      final id = row['id'] as String;
      final theirs = await refusedCopyOf(db, id);
      if (theirs == null ||
          theirs.version == row['base_version'] ||
          theirs.hash != row['payload_hash'] ||
          await _db.getSyncConflict(id) != null) {
        continue;
      }
      await noteStateBeforeKeep(db, id, theirs, await _counted(row));
      await _db.buildOnNamedCopy(id, theirs);
    }
  }

  // ── Sending what was typed here ──

  static bool _isText(Map<String, dynamic> row) =>
      row['object_type'] == 'node' || row['object_type'] == 'entry';

  /// What goes out of the queue now ([going]: each row as it was read, and as
  /// it goes) and why each of the others stays. Only here a folder or item
  /// gets the number, the key and the signature it leaves with. [refusal]:
  /// why this phone does not follow the server's team log; the team's rows
  /// wait then (INV-7).
  Future<
    ({
      List<(Map<String, dynamic>, Map<String, dynamic>)> going,
      Map<String, String> stays,
    })
  >
  rowsToSend({Object? refusal}) => whileKekFixed(() async {
    _ensureUnlocked();
    // (Killed before the reload after a pull: no later one may come.)
    if (await _resealOwnSent()) await _loadDecryptedData();
    await _aboveStrangersCopies();
    final why = refusal ?? teamLogRefusal;
    final sendable = why == null ? null : await sendableWhileRefused();
    final db = await _db.database;
    // (An older version queued these too; what lies in a folder goes first.)
    for (final row in (await _db.getDirtyObjects()).reversed) {
      if (row['is_deleted'] == 1 && _isText(row)) await _dropNeverSent(row);
    }
    final queue = await _db.getDirtyObjects();
    final rows = {
      for (final row in await _db.getAllObjects()) row['id'] as String: row,
    };
    final asked = {
      for (final c in await _db.getSyncConflictShadows()) c['object_id'],
    };
    final going = <String, (Map<String, dynamic>, Map<String, dynamic>)>{};
    final stays = <String, String>{};
    // Folders the server has not, or not any more, that stay here.
    final missing = <String>{};
    for (final row in queue) {
      final id = row['id'] as String;
      final String? reason;
      if (asked.contains(id)) {
        reason = 'changed on another device too; the user chooses';
      } else if (sendable != null && !sendable(row)) {
        reason = '$why';
      } else {
        try {
          going[id] = (row, await _asItGoes(row, rows));
          continue;
        } on TeamLogRefused catch (e) {
          reason = '$e';
        } on StateError catch (e) {
          reason = e.message;
        }
      }
      stays[id] = reason;
      if (row['object_type'] == 'node' &&
          (row['base_version'] == null ||
              (await madeFrom(db, row))?['is_deleted'] == 1)) {
        missing.add(id);
      }
    }
    // What lies in such a folder waits for it, and so does its key.
    for (var before = -1; before != missing.length;) {
      before = missing.length;
      for (final (row, _) in [...going.values]) {
        if (!missing.contains(row['parent_ref'])) continue;
        final id = row['id'] as String;
        going.remove(id);
        stays[id] = 'goes with its folder ${row['parent_ref']}, which stays';
        if (row['object_type'] == 'node') missing.add(id);
      }
    }
    return (going: going.values.toList(), stays: stays);
  });

  /// The queued [row] as it goes out: as it lies while its key is the one of
  /// its place, its number is free and today's key signed it; else sealed
  /// again whole, under the next free number. Throws why it cannot go
  /// ([TeamLogRefused], [StateError]).
  Future<Map<String, dynamic>> _asItGoes(
    Map<String, dynamic> row,
    Map<String, Map<String, dynamic>> rows,
  ) async {
    final id = row['id'] as String;
    var form = row;
    if (_isText(row)) {
      final db = await _db.database;
      final version = row['version'] as int;
      final base = row['base_version'] as int? ?? 0;
      final sent = await _db.sentVersions(id);
      final top = [base, for (final s in sent) s.version].reduce(max);
      // A delete carries what the server has, never what was typed: nothing
      // is opened or sealed, and it waits for no key.
      final from = row['is_deleted'] == 1 ? await queuedBaseOf(db, id) : null;
      if (from != null) {
        form = {
          ...row,
          for (final column in const ['payload', 'payload_hash', 'parent_ref'])
            column: from[column],
        };
      }
      if (teamLogRefusal == null) {
        await assertTrustedTeamWrites([form], heldRows: rows);
      }
      final String? key;
      final (Map<String, dynamic>, Map<String, dynamic>)? said;
      if (from != null) {
        (key, said) = (null, null);
      } else {
        (Map<String, dynamic>, Map<String, dynamic>)? text;
        try {
          text = await _openedHere(row);
        } catch (_) {} // named below
        key = _keyOfItsPlace(row, rows, ownKey: text?.$1['tier'] == 2);
        said = text ?? (throw StateError('does not open on this phone'));
      }
      final numbered =
          version > top ||
          (version > base &&
              sent.any(
                (s) => s.version == version && s.hash == form['payload_hash'],
              ));
      // (A delete has the bytes of what it was made on, and what is typed has
      // those of a stranger's copy it goes above: no mark of that.)
      final atBase =
          row['is_deleted'] != 1 &&
          version == base &&
          row['payload_hash'] == row['base_hash'] &&
          (await refusedCopyOf(db, id))?.version != base;
      final sealed = _sealedUnder(
        row['object_type'] as String,
        form['payload'] as Uint8List,
      );
      if (!atBase &&
          (!numbered || (key != null && key != sealed) || !_mySeal(form))) {
        final number = version > top ? version : top + 1;
        if (number > maxObjectVersion) throw StateError('has no next number');
        form = _signed({
          ...form,
          'version': number,
          if (said != null && (key != sealed || number != version))
            'payload': _sealed(row, said, key!, _deks[key]!, number),
        });
      }
      final team = teamLog?.team;
      final refused = team == null
          ? null
          : teamLogWriteRefusal(team, _userId!, {
              ...form,
              'signer_id': _userId,
            }, rows);
      if (refused != null) throw TeamLogRefused(refused);
    } else if (teamLogRefusal == null) {
      await assertTrustedTeamWrites([row], heldRows: rows);
    }
    if ((form['payload'] as Uint8List).length > maxObjectPayloadBytes) {
      throw StateError("exceeds the server's 1 MiB limit per object");
    }
    return form;
  }

  /// The key [row] goes out under: the one the folder it lies in has now, in
  /// the shared folder it was typed for as in the private area. Any other case
  /// waits, and the text stays here. (A shared folder's name is under its own
  /// key or the one of the folder above it. [ownKey]: a tier-2 item, under a
  /// key of its own nobody else has, wherever it lies.)
  String _keyOfItsPlace(
    Map<String, dynamic> row,
    Map<String, Map<String, dynamic>> rows, {
    required bool ownKey,
  }) {
    final sealed = _sealedUnder(
      row['object_type'] as String,
      row['payload'] as Uint8List,
    );
    final team = teamLog?.team;
    final home = team?.dekIndex[sealed]?.first as String?;
    final place = team == null || home == null && ownKey
        ? null
        : home == row['id']
        ? home
        : teamFolderAbove(rows, team, row['parent_ref'] as String?);
    if (home != place) {
      throw StateError(
        'has no place: it was typed for another folder than the one it is in '
        'now, and other people read there',
      );
    }
    final above = row['parent_ref'] as String?;
    final key = home != null
        ? TeamLog.currentKey(team!, home)!
        : sealed != null && (ownKey || above == null)
        ? sealed
        : _writeDekId(above);
    if (_deks.containsKey(key)) return key;
    // Who made it, then who else may have it.
    final others = home == null
        ? const <String>{}
        : {
            team!.folders[home]!.last[1],
            for (final MapEntry(key: id, value: member) in team.members.entries)
              if (member.active && TeamLog.mayHoldKey(team, id, key)) id,
          }.difference({_userId});
    throw StateError(
      'waits for the key of ${_nodes[home]?.name ?? 'its folder'}'
      '${others.isEmpty ? '' : '; ${others.join(', ')} may have it'}',
    );
  }

  /// Whether today's key of this account signed [row] as it is.
  bool _mySeal(Map<String, dynamic> row) {
    final signature = row['client_signature'];
    return signature is Uint8List &&
        _crypto.verifyDetached(
          signature: signature,
          message: _crypto.buildSyncSignatureData(
            id: row['id'] as String,
            objectType: row['object_type'] as String,
            parentRef: row['parent_ref'] as String?,
            targetUserId: row['target_user_id'] as String?,
            isDeleted: row['is_deleted'] as int,
            version: row['version'] as int,
            payloadHashHex: row['payload_hash'] as String? ?? '',
          ),
          publicKey: _signingPublicKey!,
        );
  }

  /// [rows] of [rowsToSend], right before their request: each stored as it
  /// goes with its number as sent, unless it was typed on meanwhile. The ids
  /// that may go.
  Future<Set<Object?>> readyToSend(
    List<(Map<String, dynamic>, Map<String, dynamic>)> rows,
  ) => whileKekFixed(() async {
    final ready = <Object?>{};
    var renewed = false;
    for (final (row, form) in rows) {
      if (_isText(row) && !await _db.readyToSend(row, form)) continue;
      ready.add(row['id']);
      renewed = renewed || !identical(row, form);
    }
    if (renewed && isUnlocked) await _loadDecryptedData();
    return ready;
  });

  /// The queued keys a queued folder or item is sealed under or brings along:
  /// they are sent with it until a pull has brought it.
  Future<Set<Object?>> keysOfUnsent() async {
    final queue = await _db.getDirtyObjects();
    final needing = {
      for (final row in queue)
        if (_isText(row)) ...[
          row['id'],
          _sealedUnder(
            row['object_type'] as String,
            row['payload'] as Uint8List,
          ),
        ],
    };
    return {
      for (final row in queue)
        if (row['object_type'] == 'dek' &&
            (needing.contains(row['id']) ||
                needing.contains(row['parent_ref'])))
          row['id'],
    };
  }

  /// The second pass of a pull: a question about nothing the user typed ends
  /// here, once both copies open. Their copy says the same as mine: it is
  /// taken, mine has arrived. It says the same as the copy mine was made on
  /// (a colleague's new key, a new number): mine builds on it and goes out.
  /// It only ends questions, and never one
  /// * whose copy is not the newest one seen ([serverHoldsIt]), or is the one
  ///   the change builds on already (the core: my base says nothing new);
  /// * whose writer may not write there by today's log;
  /// * where the old and the new key are not of one shared folder, or both of
  ///   this account alone.
  /// Whatever fails leaves the question to the user.
  Future<void> _settleQuestions() async {
    if (teamLogRefusal != null) return;
    final questions = await _db.getSyncConflictShadows();
    if (questions.isEmpty) return;
    final db = await _db.database;
    final newest = await serverHoldsIt(db);
    final rows = {
      for (final row in await _db.getAllObjects()) row['id'] as String: row,
    };
    for (final question in questions) {
      final theirs = questionCopy(question);
      final mine = rows[question['object_id']];
      if (theirs == null ||
          mine == null ||
          mine['queued'] != 1 ||
          !newest(theirs) ||
          !_mayWriteThere(theirs, rows)) {
        continue;
      }
      try {
        final from = await madeFrom(db, mine);
        final said = _opened(theirs, _deks);
        final decision = pulledDecision(
          mine,
          from,
          theirs,
          saysMine: _saysTheSame(
            theirs,
            said,
            mine,
            await _openedWith(mine, (said, _) => said),
          ),
          saysBase:
              from != null &&
              _sameReaders(theirs, from) &&
              _saysTheSame(
                theirs,
                said,
                from,
                await _openedWith(from, (said, _) => said),
              ),
        );
        final id = mine['id'] as String;
        if (decision == 'sent') await _db.takeServerConflictCopy(id);
        if (decision == 'adopt_as_base') {
          await _db.buildOnServerConflictCopy(id);
        }
      } catch (e) {
        debugPrint('Question of ${mine['id']} stays: ${e.runtimeType}');
      }
    }
  }

  /// Whether who signed [theirs] may write there by today's log; in the
  /// private area only this account may. (The pull also takes what somebody
  /// wrote before he lost the right.)
  bool _mayWriteThere(
    Map<String, Object?> theirs,
    Map<String, Map<String, dynamic>> rows,
  ) {
    final team = teamLog?.team;
    final signer = theirs['signer_id'] as String?;
    final id = theirs['id']! as String;
    final folder = team == null
        ? null
        : TeamLog.isTeamFolder(team, id)
        ? id
        : teamFolderAbove(rows, team, theirs['parent_ref'] as String?);
    return folder == null
        ? signer == _userId
        : signer != null && TeamLog.mayWrite(team!, folder, signer);
  }

  /// Whether the same people read both: the keys are of one shared folder in
  /// the log, or both of this account alone.
  bool _sameReaders(Map<String, Object?> a, Map<String, Object?> b) {
    Object? folder(Map<String, Object?> row) {
      final key = _sealedUnder(
        row['object_type']! as String,
        row['payload']! as Uint8List,
      );
      return teamLog?.team.dekIndex[key]?.first;
    }

    return folder(a) == folder(b);
  }

  /// Whether two copies of an object say the same: all their content (also
  /// what this phone has no name for, and the time of the change), the
  /// folder, the delete mark and who else may edit it.
  static bool _saysTheSame(
    Map<String, Object?> a,
    (Map<String, dynamic>, Map<String, dynamic>) saysA,
    Map<String, Object?> b,
    (Map<String, dynamic>, Map<String, dynamic>) saysB,
  ) {
    bool same(Object? x, Object? y) => switch ((x, y)) {
      (final Map x, final Map y) =>
        x.length == y.length &&
            x.keys.every((k) => y.containsKey(k) && same(x[k], y[k])),
      (final List x, final List y) =>
        x.length == y.length &&
            [
              for (var i = 0; i < x.length; i++) i,
            ].every((i) => same(x[i], y[i])),
      _ => x == y,
    };
    return a['parent_ref'] == b['parent_ref'] &&
        a['is_deleted'] == b['is_deleted'] &&
        (a['write_policy'] ?? 'owner_only') ==
            (b['write_policy'] ?? 'owner_only') &&
        same(saysA.$1, saysB.$1) &&
        same(saysA.$2, saysB.$2);
  }

  /// [dekId] unwrapped from its key row under this account's KEK, or null.
  Future<Uint8List?> _ownWrappedDek(String dekId) async {
    final row = await _db.getObject(dekId);
    if (row == null || row['object_type'] != 'dek' || _kek == null) return null;
    final payload = row['payload'] as Uint8List;
    if (!_crypto.isEncryptedEnvelope(payload)) return null;
    try {
      return _crypto.unwrapDEK(
        payload,
        _kek!,
        dekId,
        version: row['version'] as int? ?? 1,
      );
    } catch (_) {
      return null;
    }
  }

  /// R12-N7 (review 12 of d70aba5): the KEKs before each password change,
  /// each wrapped under the current KEK (as a DEK under [formerKekId]). An
  /// export file saved outside the app before a change is still sealed
  /// under one; its import opens it with them. A KEK move re-wraps them.
  static const formerKeksSetting = 'former_keks';
  static const formerKekId = '00000000000000000000FMRKEK';

  /// The former KEKs ([formerKeksSetting]) the current KEK opens.
  Future<List<Uint8List>> _formerKeks() async {
    final raw = await _db.getSetting(formerKeksSetting);
    final keks = <Uint8List>[];
    if (raw == null || _kek == null) return keks;
    for (final wrapped in jsonDecode(raw) as List) {
      if (wrapped is! String) continue;
      final kek = _crypto.unwrapDEKOrNull(wrapped, _kek!, formerKekId);
      if (kek != null) keks.add(kek);
    }
    return keks;
  }

  /// The key [payload] of a folder or item row is sealed under, or null.
  String? _sealedUnder(String type, Uint8List payload) {
    if (type == 'entry' && _crypto.isCanonicalEntryPayload(payload)) {
      return _crypto.entryPayloadDekId(payload);
    }
    if ((type == 'node' || type == 'entry') &&
        _crypto.isEncryptedEnvelope(payload)) {
      return _crypto.envelopeDekId(payload);
    }
    return null;
  }

  /// R13 i9: [row] is a folder or item of a team folder this account writes.
  bool inTeamFolderIWrite(Map<String, dynamic> row) {
    final team = teamLog?.team;
    final dekId = _sealedUnder(
      row['object_type'] as String,
      row['payload'] as Uint8List,
    );
    final folder = team?.dekIndex[dekId]?.first as String?;
    return folder != null && TeamLog.mayWrite(team!, folder, _userId!);
  }

  /// R11-P0-3 (review 11 of de4a8891): each key a folder or item of [rows]
  /// is sealed under that this phone holds, wrapped under the KEK, for an
  /// export file (dek id -> base64). [reapplyUnsentChanges] opens them again.
  Future<Map<String, String>> keysForExport(
    Iterable<Map<String, dynamic>> rows,
  ) => whileKekFixed(() async {
    if (!isUnlocked || _kekDekId == null) return const {};
    final keys = <String, String>{};
    for (final row in rows) {
      final raw = row['payload'];
      final payload = raw is String ? base64Decode(raw) : raw as Uint8List;
      final dekId = _sealedUnder(row['object_type'] as String, payload);
      if (dekId == null || keys.containsKey(dekId)) continue;
      final kept = _deks[dekId] == null
          ? (await _keptKeys(dekId)).firstOrNull
          : null;
      final key = _deks[dekId] ?? kept;
      if (key == null) continue;
      keys[dekId] = base64Encode(
        _crypto.wrapDEK(key, dekId, _kek!, _kekDekId!),
      );
      if (kept != null) _crypto.zeroize(kept);
    }
    return keys;
  });

  /// R13 b3 (int10-e review 2, B3; the desktop's may_reseal "mine", the
  /// page's resealOwnWritesUnderSuccessors): what this account wrote in a
  /// team folder and the server took, live, on a key of that folder a re-key
  /// replaced, goes out again one version up under the folder's current key.
  /// The device that made that key did not hold the one before it (a restored
  /// server lost it) and left the item on it: no device showed the item any
  /// more, this phone neither, and nobody was told. Not:
  /// * a row another account signed, or one whose server copy is another one
  ///   ([serverHoldsIt], a conflict held aside, below a folder the pulls
  ///   refused): the reseal would go over it or be refused on every push;
  /// * what the server's push rule refuses this account there now (lowered to
  ///   read, the folder waits for a re-key): it stays as it is;
  /// * under any key but the one the trusted log names current and this phone
  ///   holds.
  /// The write changes the key alone (queued_base.dart): it gives way to any
  /// copy another device sent meanwhile, and one that waits here is taken back
  /// once the same conditions no longer hold. Whether a row changed.
  Future<bool> _resealOwnSent() async {
    final team = teamLog?.team;
    if (team == null || _signingSecretKey == null) return false;
    final db = await _db.database;
    final rows = {
      for (final row in await _db.getAllObjects()) row['id'] as String: row,
    };
    final serverHolds = await serverHoldsIt(db);
    var changed = false;
    final due = <String, String>{}; // id -> the team key it is under
    final sent = <String, int>{}; // numbers used already
    for (var MapEntry(key: id, value: row) in rows.entries) {
      if (row['is_deleted'] == 1) continue;
      if (row['queued'] == 1) {
        if (!await isKeyOnly(db, row)) continue;
        if (serverHolds((await queuedBaseOf(db, id))!) &&
            teamLogWriteRefusal(team, _userId!, row, rows) == null) {
          continue;
        }
        sent[id] = await _db.highestSentVersion(id) ?? 0;
        await _db.withdrawKeyOnly(id);
        changed = true;
        row = rows[id] = (await _db.getObject(id))!; // judged again
      }
      final sealed = _sealedUnder(
        row['object_type'] as String,
        row['payload'] as Uint8List,
      );
      if (team.dekIndex.containsKey(sealed)) due[id] = sealed!;
    }
    if (due.isEmpty) return changed;
    final keys = due.values.toSet().toList();
    final targets =
        syncCore('reseal_targets', {
              'team': syncCoreTeam(team, _userId ?? '', keys: keys),
              'held': _deks.keys.toList(),
              'keys': keys,
            })
            as List;
    final to = {for (var i = 0; i < keys.length; i++) keys[i]: targets[i]};
    final conflicts = {
      for (final c in await _db.getSyncConflictShadows()) c['object_id'],
    };
    for (final MapEntry(key: id, value: sealed) in due.entries) {
      final row = rows[id]!;
      final target = to[sealed] as Map;
      if (target['send'] != 'reseal' ||
          conflicts.contains(id) ||
          !serverHolds(row) ||
          !_accountSigned(row)) {
        continue;
      }
      final parentRef = row['parent_ref'] as String?;
      if ((await refusedFoldersAbove(
        db,
        id,
      )).any((f) => !serverHolds(rows[f.id]!))) {
        continue;
      }
      final version = max(row['version'] as int, sent[id] ?? 0) + 1;
      if (version > maxObjectVersion) continue;
      final old = await _replacedDek(sealed, team);
      if (old == null) continue;
      final keyId = target['key'] as String;
      final payload = _sealAgain(
        row,
        {sealed: old},
        keyId,
        _deks[keyId]!,
        version,
      );
      _crypto.zeroize(old);
      if (payload == null) continue;
      final type = row['object_type'] as String;
      if (payload.length > maxObjectPayloadBytes ||
          teamLogWriteRefusal(team, _userId!, {
                'id': id,
                'object_type': type,
                'parent_ref': parentRef,
                'payload': payload,
                'is_deleted': 0,
                'signer_id': _userId,
              }, rows) !=
              null) {
        continue;
      }
      final payloadHash = _crypto.sha256Hex(payload);
      try {
        await _db.upsertObject(
          id: id,
          objectType: type,
          payload: payload,
          ownerId: row['owner_id'] as String?,
          parentRef: parentRef,
          version: version,
          commitSeq: row['commit_seq'] as int?,
          payloadHash: payloadHash,
          clientSignature: _crypto.signSyncObject(
            id: id,
            objectType: type,
            parentRef: parentRef,
            targetUserId: null,
            isDeleted: 0,
            version: version,
            payloadHashHex: payloadHash,
            signingSecretKey: _signingSecretKey!,
          ),
          queued: true,
          writePolicy: row['write_policy'] as String?,
          accessLevel: row['access_level'] as String?,
          replaces: (
            version: row['version'] as int,
            hash: row['payload_hash'] as String?,
          ),
          keyOnly: true,
        );
        changed = true;
      } on StaleRowException {
        continue; // Edited or pulled meanwhile: judged again next time.
      }
    }
    return changed;
  }

  /// Whether this account signed [row]: the account its pull verified, for a
  /// row written here and not pulled since its signature, never `owner_id`
  /// (the server's word).
  bool _accountSigned(Map<String, dynamic> row) {
    final signer = row['signer_id'] as String?;
    return signer == null ? _mySeal(row) : signer == _userId;
  }

  /// [dekId], a replaced key of a team folder, from the key store: kept under
  /// the very record the trusted log has of it. The log lets nobody hold it
  /// any more, so it is never in [_deks]; the caller opens with it what this
  /// account wrote, nothing else.
  Future<Uint8List?> _replacedDek(String dekId, TeamState team) async {
    final record = _namedRecord(team, dekId)!;
    try {
      return await openHeldKey(
        await _db.database,
        crypto: _crypto,
        kek: _kek!,
        dekId: dekId,
        named: {
          'genesis': record.genesis,
          'folder': record.folder,
          'author': record.author,
          'may_use': true,
        },
        user: _userId!,
      );
    } on SyncCoreRefusal {
      return null; // An unknown source or state is refused, not used.
    }
  }

  /// The folder or item [row], sealed with a key in [keys], as it is under
  /// [dekId] ([dek]) at [version]. Null when it is not this account's
  /// ciphertext under that key: left as it is.
  Uint8List? _sealAgain(
    Map<String, dynamic> row,
    Map<String, Uint8List> keys,
    String dekId,
    Uint8List dek,
    int version,
  ) {
    try {
      return _sealed(row, _opened(row, keys), dekId, dek, version);
    } catch (_) {
      return null;
    }
  }

  /// [said] (all that [row] says, also what this phone has no name for) as
  /// the payload of [row] under [dekId] ([dek]) at [version].
  Uint8List _sealed(
    Map<String, dynamic> row,
    (Map<String, dynamic>, Map<String, dynamic>) said,
    String dekId,
    Uint8List dek,
    int version,
  ) {
    final id = row['id'] as String;
    final (meta, data) = said;
    return row['object_type'] == 'entry'
        ? _crypto.encryptEntryPayload(meta, data, dek, dekId, id, version)
        : _crypto.encryptEnvelope(
            meta,
            dek,
            dekId,
            id,
            version,
            BlobKind.nodeMeta,
          );
  }

  void _ensureUnlocked() {
    if (!isUnlocked) {
      throw StateError('Vault is locked. Call unlock() first.');
    }
  }

  // ── Offline vault creation ──

  /// Create a brand-new local vault (like desktop `sezam init`).
  ///
  /// 1. Generate Ed25519 + X25519 keypairs
  /// 2. Generate Argon2id salt, derive KEK from password
  /// 3. Encrypt keypair with KEK
  /// 4. Store encrypted keypair + salt in secure storage
  /// 5. Create SQLite database with root DEK, audit DEK, root node
  ///
  /// After this, the vault is unlocked and ready for use.
  Future<void> createVault(String password) async {
    await _crypto.init();

    // 1. Generate keypairs
    final signingKp = _crypto.generateSigningKeypair();
    final encryptionKp = _crypto.generateEncryptionKeypair();

    // Build combined keypair bytes: signing_sk(64) + encryption_sk(32)
    final keypairBytes = Uint8List(96);
    keypairBytes.setRange(0, 64, signingKp.sk);
    keypairBytes.setRange(64, 96, encryptionKp.sk);

    // 2. Generate Argon2id salt (16 bytes)
    final argon2Salt = _crypto.randomBytes(16);

    // Mobile-friendly Argon2id params
    const timeCost = 2;
    const memoryCost = 131072; // 128 MB
    const parallelism = 4;

    // Derive KEK + auth_proof
    final derived = await _crypto.deriveKEK(
      password,
      argon2Salt,
      timeCost: timeCost,
      memoryCost: memoryCost,
      parallelism: parallelism,
    );
    final kek = Uint8List.sublistView(derived, 0, 32);
    derived.fillRange(32, derived.length, 0);

    // 2b. Initialize database early so we can persist kekDekId
    await _db.database; // Ensure DB schema is created

    // Generate and persist kekDekId (synthetic KEK ULID for AAD)
    final kekDekId = _generateId();
    await _db.setSetting('kek_dek_id', kekDekId);

    // 3. Encrypt keypair with KEK
    final userObjectId = _generateId();
    final encryptedKeypair = _crypto.wrapKeypair(
      keypairBytes,
      kek,
      kekDekId,
      userObjectId,
    );

    // 4. Store encrypted keypair + salt + IDs in secure storage
    final secureStorage = const FlutterSecureStorage(
      aOptions: AndroidOptions(encryptedSharedPreferences: true),
      iOptions: IOSOptions(
        accessibility: KeychainAccessibility.first_unlock_this_device,
      ),
    );

    await secureStorage.write(
      key: 'sezam_encrypted_keypair',
      value: bytesToHex(encryptedKeypair),
    );
    await secureStorage.write(
      key: 'sezam_argon2_salt',
      value: bytesToHex(argon2Salt),
    );
    await secureStorage.write(
      key: 'sezam_argon2_time_cost',
      value: timeCost.toString(),
    );
    await secureStorage.write(
      key: 'sezam_argon2_memory_cost',
      value: memoryCost.toString(),
    );
    await secureStorage.write(
      key: 'sezam_argon2_parallelism',
      value: parallelism.toString(),
    );
    await secureStorage.write(key: 'sezam_user_object_id', value: userObjectId);

    // 5. Unlock with the derived keys
    _kek = kek;
    _kekDekId = kekDekId;
    _signingSecretKey = signingKp.sk;
    _signingPublicKey = signingKp.pk;
    _encryptionSecretKey = encryptionKp.sk;
    _encryptionPublicKey = encryptionKp.pk;
    _userId = 'local';

    // Create root DEK
    await createRootDEK();

    // Create audit DEK (separate DEK for audit log entries)
    await _createAuditDEK();

    // Create root node (top-level folder)
    await _createRootNode();
  }

  /// Create audit DEK for audit log entries.
  Future<void> _createAuditDEK() async {
    _ensureUnlocked();

    final dekBytes = _crypto.generateDEK();
    final dekId = _generateId();
    final wrappedDek = _crypto.wrapDEK(dekBytes, dekId, _kek!, _kekDekId!);
    final payloadHash = _crypto.sha256Hex(wrappedDek);

    final signature = _crypto.signSyncObject(
      id: dekId,
      objectType: 'dek',
      parentRef: null,
      targetUserId: null,
      isDeleted: 0,
      version: 1,
      payloadHashHex: payloadHash,
      signingSecretKey: _signingSecretKey!,
    );

    await _db.upsertObject(
      id: dekId,
      objectType: 'dek',
      payload: wrappedDek,
      ownerId: _userId,
      version: 1,
      payloadHash: payloadHash,
      clientSignature: signature,
      queued: true,
    );

    _holdNewKey(dekId, dekBytes);
  }

  /// Create the root node (top-level folder that contains all other folders).
  Future<void> _createRootNode() async {
    _ensureUnlocked();

    final id = _generateId();
    final dekId = _rootDekId!;
    final dek = _deks[dekId]!;

    final meta = {'name': 'Root'};
    final payload = _crypto.encryptEnvelope(
      meta,
      dek,
      dekId,
      id,
      1,
      BlobKind.nodeMeta,
    );
    final payloadHash = _crypto.sha256Hex(payload);

    final signature = _crypto.signSyncObject(
      id: id,
      objectType: 'node',
      parentRef: null,
      targetUserId: null,
      isDeleted: 0,
      version: 1,
      payloadHashHex: payloadHash,
      signingSecretKey: _signingSecretKey!,
    );

    await _db.upsertObject(
      id: id,
      objectType: 'node',
      payload: payload,
      ownerId: _userId,
      version: 1,
      payloadHash: payloadHash,
      clientSignature: signature,
      queued: true,
    );

    final node = VaultNode(id: id, name: 'Root', version: 1);
    _nodes[id] = node;
    _rootNodeId = id;
  }
}
