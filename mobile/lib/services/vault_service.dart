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

import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import '../models/vault_models.dart';
import 'below_refused.dart';
import 'crypto_service.dart';
import 'database_service.dart';
import 'key_store.dart';
import 'queued_base.dart';
import 'sync_checkpoint.dart';
import 'sync_core.dart';
import 'sync_limits.dart';
import 'sync_service.dart' show SyncService, confirmedStateObject;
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

  /// How each key of [deks] was opened: kek, envelope, archive or import.
  final openedBy = <String, String>{};
  final keptOnly = <String>{};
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
  VaultService._();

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
    _keptOnly.clear();
    _fromKeyStore.clear();

    final load = await _openMirrorKeys(teamLog, teamLogRefusal != null);
    _deks.addAll(load.deks);
    _keptOnly.addAll(load.keptOnly);
    _rootDekId ??= load.firstKek;
    if (load.contested.contains(_rootDekId)) _rootDekId = null;
    await _openFromKeyStore(load);
  }

  /// What the mirror (key rows, envelopes, own archives, keys kept for
  /// unsent rows) opens under [log] ([refused]: the log is refused, INV-7),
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
      await _openKeptKeys(team, contested, load);
    }
    return load;
  }

  /// Team keys held only through [unsentKeysSetting] (no key row or envelope
  /// gave them this load). [keepKeysOfUnsent] keeps them until one does.
  final Set<String> _keptOnly = {};

  /// R1 (review C11): keys of [_deks] the key store gave this load (the
  /// mirror no longer opens them).
  final Set<String> _fromKeyStore = {};

  /// The keys this load took from the key store, not from the mirror.
  @visibleForTesting
  Set<String> get keysFromKeyStore => Set.unmodifiable(_fromKeyStore);

  /// R11-P0-3 (review 11 of de4a8891): a team key the restored server lost
  /// (row and envelope) that an imported file brought back sealed the items
  /// sent with it; dropped from the phone at the next load, they were sent
  /// but unreadable here. A kept key opens only as an envelope would: the
  /// trusted log names it and lets this account hold it, and no other copy
  /// of it disagrees.
  Future<void> _openKeptKeys(
    TeamState team,
    Set<String> contested,
    _KeyLoad load,
  ) async {
    final raw = await _db.getSetting(_unsentKeysSetting);
    if (raw == null) return;
    for (final MapEntry(key: dekId, value: wrapped)
        in (jsonDecode(raw) as Map<String, dynamic>).entries) {
      if (wrapped is! String ||
          load.deks.containsKey(dekId) ||
          contested.contains(dekId) ||
          !team.dekIndex.containsKey(dekId) ||
          !TeamLog.mayHoldKey(team, _userId!, dekId)) {
        continue;
      }
      // Null: wrapped under a KEK before a password change this phone missed.
      final dek = _crypto.unwrapDEKOrNull(wrapped, _kek!, dekId);
      if (dek == null) continue;
      load.deks[dekId] = dek;
      load.openedBy[dekId] = 'import';
      load.keptOnly.add(dekId);
    }
  }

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
    final db = await _db.database;
    final user = _userId!;
    final kek = _kek!;
    final kekId = keyStoreKekId(_kekDekId!, kek);
    var added = 0;
    await db.transaction((txn) async {
      for (final MapEntry(key: dekId, value: source) in load.openedBy.entries) {
        final raw = load.deks[dekId];
        if (raw == null) continue;
        // Only a trusted log's record: under an untrusted log [load] holds
        // no key the log names (the key rows it names are skipped, the
        // envelopes need the pinned genesis, which the core's trust rule
        // takes as trust (core/src/trust.rs log_trusted), and the archive
        // and import paths need a trusted log), so the record is null there.
        final record = _namedRecord(team, dekId);
        // Review C5a: an own key (its KEK opened it) is bound only to a
        // record of this account.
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
        final outcome = await keepKey(
          txn,
          crypto: _crypto,
          kek: kek,
          kekId: kekId,
          dekId: dekId,
          raw: raw,
          source: source,
          binding: binding,
          matchesLog: (entry) =>
              heldKeyUse(entry, named, user)['use'] == 'open',
        );
        if (outcome == 'kept' || outcome == 'conflict') added++;
      }
    });
    return added;
  }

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
    _nodes.clear();
    _entries.clear();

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

    // Decrypt nodes
    final nodeRows = await _db.getObjectsByType('node');
    for (final row in nodeRows) {
      if (unauthorized.contains(row['id'])) continue;
      try {
        final payload = row['payload'] as Uint8List;
        final id = row['id'] as String;
        final parentRef = row['parent_ref'] as String?;
        final version = row['version'] as int;
        final commitSeq = row['commit_seq'] as int?;

        if (_crypto.isEncryptedEnvelope(payload)) {
          // Review 18c300f R16-H2: the personal mark is what the sealed meta
          // says; it counts on a folder this account signed (a teammate
          // holding a team key could seal one that says it), as the web's.
          final json = _crypto.decryptEnvelope(
            payload,
            id,
            version,
            _deks,
            expectedBlobKind: BlobKind.nodeMeta,
          );
          json['personal'] = json['personal'] == true && isOwnRow(row, _userId);
          _nodes[id] = VaultNode.fromJson(
            id,
            json,
            parentRef: parentRef,
            version: version,
            commitSeq: commitSeq,
            dekId: _crypto.envelopeDekId(payload),
          );
        } else {
          // Legacy plaintext
          final json = jsonDecode(utf8.decode(payload)) as Map<String, dynamic>
            ..remove('personal');
          _nodes[id] = VaultNode.fromJson(
            id,
            json,
            parentRef: parentRef,
            version: version,
            commitSeq: commitSeq,
          );
        }

        // Find root node (no parent). TL7: a personal root is top-level
        // too but never the root.
        if ((parentRef == null || parentRef.isEmpty) && !_nodes[id]!.personal) {
          _rootNodeId = id;
        }
      } catch (e) {
        // Skip nodes that fail to decrypt
      }
    }

    // The root DEK is the one the root folder is encrypted with — not merely
    // the first DEK that unwraps (that could be a personal DEK).
    final rootNodeDekId = _nodes[_rootNodeId]?.dekId;
    if (rootNodeDekId != null && _deks.containsKey(rootNodeDekId)) {
      _rootDekId = rootNodeDekId;
    }

    // Decrypt entries
    final entryRows = await _db.getObjectsByType('entry');
    for (final row in entryRows) {
      // A queued copy is this phone's own change, whoever made the item: a
      // removal of its author hid it, and nothing could settle or drop it.
      if (unauthorized.contains(row['id']) && row['queued'] != 1) continue;
      try {
        final payload = row['payload'] as Uint8List;
        final id = row['id'] as String;
        final parentRef = row['parent_ref'] as String?;
        final version = row['version'] as int;
        final commitSeq = row['commit_seq'] as int?;
        final ownerId = row['owner_id'] as String?;
        final writePolicy = row['write_policy'] as String? ?? 'owner_only';

        if (_crypto.isCanonicalEntryPayload(payload)) {
          // Canonical two-envelope framing: u32be(meta_len) || meta_env || data_env
          final json = _crypto.decryptEntryPayload(payload, id, version, _deks);
          _entries[id] = VaultEntry.fromJson(
            id,
            json,
            parentRef: parentRef,
            version: version,
            commitSeq: commitSeq,
            ownerId: ownerId,
            dekId: _crypto.entryPayloadDekId(payload),
            writePolicy: writePolicy,
            accessLevel: parentRef == null
                ? null
                : folderAccessLevels[parentRef],
          );
        } else if (_crypto.isEncryptedEnvelope(payload)) {
          // Legacy single-envelope entry (pre-C6 mobile format)
          final json = _crypto.decryptEnvelope(
            payload,
            id,
            version,
            _deks,
            expectedBlobKind: BlobKind.entryData,
          );
          _entries[id] = VaultEntry.fromJson(
            id,
            json,
            parentRef: parentRef,
            version: version,
            commitSeq: commitSeq,
            ownerId: ownerId,
            dekId: _crypto.envelopeDekId(payload),
            writePolicy: writePolicy,
            accessLevel: parentRef == null
                ? null
                : folderAccessLevels[parentRef],
          );
        } else {
          // Legacy plaintext
          final json = jsonDecode(utf8.decode(payload)) as Map<String, dynamic>;
          _entries[id] = VaultEntry.fromJson(
            id,
            json,
            parentRef: parentRef,
            version: version,
            commitSeq: commitSeq,
            ownerId: ownerId,
            writePolicy: writePolicy,
            accessLevel: parentRef == null
                ? null
                : folderAccessLevels[parentRef],
          );
        }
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
          for (final n in _nodes.values)
            if (n.personal) n.id,
        },
        dekIds: {
          for (final n in _nodes.values) n.id: n.dekId,
          for (final e in _entries.values) e.id: e.dekId,
        },
        heldDekIds: _deks.keys.toSet(),
        tier2Entries: {
          for (final e in _entries.values)
            if (e.tier == 2) e.id,
        },
      );
      _nodes.removeWhere((id, _) => !shown.contains(id));
      _entries.removeWhere((id, _) => !shown.contains(id));
      if (!_nodes.containsKey(_rootNodeId)) _rootNodeId = null;
    }

    final dekRows = await _db.getObjectsByType('dek');
    _folderDekIds
      ..clear()
      ..addAll(
        folderDekIdsFrom(
          dekRows: dekRows,
          heldDekIds: _deks.keys.toSet(),
          team: teamLog?.team,
          userId: _userId,
          tier2DekIds: {
            for (final entry in _entries.values)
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
    _deks[dekId] = dek;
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

    _deks[personalDekId] = personalDekBytes;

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

  /// Update an existing entry.
  Future<VaultEntry> updateEntry({
    required String entryId,
    String? name,
    List<EntryField>? fields,
    List<String>? tags,
    String? notes,
    String? writePolicy,
    int? expectedVersion,
    ({int version, String? hash})? rebaseOn,
  }) => whileKekFixed(() async {
    _ensureUnlocked();

    final existing = _entries[entryId];
    if (existing == null) throw StateError('Entry not found: $entryId');
    if (!existing.canEdit(_userId, isAdmin)) {
      throw StateError('Entry is read-only');
    }
    ensureEditBase(existing, expectedVersion);

    final updatedName = name ?? existing.name;
    final updatedFields = fields ?? existing.fields;
    final updatedTags = tags ?? existing.tags;
    final updatedNotes = notes ?? existing.notes;
    final updatedPolicy = writePolicy ?? existing.writePolicy;
    // [rebaseOn]: keep a conflicting local change on top of the server's.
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

    final dekId = _writeDekId(
      existing.parentRef,
      existingDekId: existing.dekId,
      existingParentRef: existing.parentRef,
    );
    final dek = _deks[dekId]!;

    // The change starts from the item as it lies here, opened whole: what
    // another program wrote into it and the phone has no name for (the
    // desktop's AI settings and tier, its time of creation, a field's type)
    // stays.
    final (metaJson, dataJson) = _openedEntry(storedRow!);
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
    await _assertTeamLogAllows(
      id: entryId,
      objectType: 'entry',
      parentRef: existing.parentRef,
      payload: payload,
    );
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
        replacesVersion: rebaseOn == null ? existing.version : null,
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

  /// The item [row] opened, its two parts apart (older rows are one part).
  (Map<String, dynamic>, Map<String, dynamic>) _openedEntry(
    Map<String, dynamic> row,
  ) {
    final payload = row['payload'] as Uint8List;
    final id = row['id'] as String;
    final version = row['version'] as int;
    if (_crypto.isCanonicalEntryPayload(payload)) {
      return _crypto.decryptEntryParts(payload, id, version, _deks);
    }
    final whole = _crypto.isEncryptedEnvelope(payload)
        ? _crypto.decryptEnvelope(
            payload,
            id,
            version,
            _deks,
            expectedBlobKind: BlobKind.entryData,
          )
        : jsonDecode(utf8.decode(payload)) as Map<String, dynamic>;
    return (
      whole,
      {
        for (final part in const ['fields', 'notes'])
          if (whole.containsKey(part)) part: whole.remove(part),
      },
    );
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

  /// Conflict "keep mine": put this device's change on top of the server
  /// version (version = server + 1, re-encrypted and re-signed, still dirty),
  /// so the next push is accepted. The conflict shadow stays until then.
  /// False for a change that cannot be rebased here (keep it held aside).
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
        if (plan == null) {
          return _keepOverServerCopy(objectId, serverVersion, row);
        }
        return _keepBelowRefused(objectId, serverVersion, plan);
      });

  Future<bool> _keepOverServerCopy(
    String objectId,
    int serverVersion,
    Map<String, dynamic> row,
  ) async {
    // S1: rebased on the server copy held aside, as (version, hash).
    final shadow = await _db.getSyncConflict(objectId);
    final serverHash = shadow?['server_version'] == serverVersion
        ? shadow!['server_payload_hash'] as String?
        : null;
    final version = serverVersion + 1;
    if ((row['is_deleted'] as int? ?? 0) == 1) {
      final payload = row['payload'] as Uint8List;
      final payloadHash = _crypto.sha256Hex(payload);
      // Capability run 567: the phone moves nothing, so a delete kept on
      // top of the server copy stays where that copy is. Its own older
      // parent read as a move; with that parent moved below the folder
      // meanwhile, the server refused it (folder_move_cycle) every push.
      final serverRow = serverHash == null ? null : shadow!['server_row'];
      final String? parentRef = serverRow is String
          ? (jsonDecode(serverRow) as Map)['parent_ref'] as String?
          : row['parent_ref'] as String?;
      await assertTrustedTeamWrites([
        {...row, 'parent_ref': parentRef},
      ]);
      if (serverHash == null) return false; // web-p7 review 3 B1 (below)
      await _db.upsertObject(
        id: objectId,
        objectType: row['object_type'] as String,
        payload: payload,
        ownerId: row['owner_id'] as String?,
        parentRef: parentRef,
        targetUserId: row['target_user_id'] as String?,
        version: version,
        commitSeq: row['commit_seq'] as int?,
        isDeleted: 1,
        payloadHash: payloadHash,
        clientSignature: _crypto.signSyncObject(
          id: objectId,
          objectType: row['object_type'] as String,
          parentRef: parentRef,
          targetUserId: row['target_user_id'] as String?,
          isDeleted: 1,
          version: version,
          payloadHashHex: payloadHash,
          signingSecretKey: _signingSecretKey!,
        ),
        queued: true,
        writePolicy: row['write_policy'] as String?,
        accessLevel: row['access_level'] as String?,
        rebaseOn: (version: serverVersion, hash: serverHash),
      );
      return true;
    }
    // web-p7 review 3 B1: never a rebase on a server copy this phone holds
    // no hash of. The server takes no base given by version only.
    // The change keeps its base, held aside.
    if (serverHash == null) return false;
    if (row['object_type'] == 'entry' && _entries.containsKey(objectId)) {
      await updateEntry(
        entryId: objectId,
        rebaseOn: (version: serverVersion, hash: serverHash),
      );
      return true;
    }
    return false;
  }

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
  /// (The change is judged when it is built again, as any edit.)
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
    final row = (await _db.getObject(objectId))!;
    var kept = true;
    if (own != null) {
      await noteStateBeforeKeep(db, objectId, own, await _counted(row));
      if (row['object_type'] == 'entry' &&
          (row['is_deleted'] as int? ?? 0) == 0) {
        await updateEntry(entryId: objectId, rebaseOn: own);
      } else {
        await (await _resealOver(row, own))();
      }
    } else if (await _db.getSyncConflict(objectId) != null) {
      // A server copy the pull took and held aside: kept on top of it.
      kept = await _keepOverServerCopy(objectId, serverVersion, row);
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
    final kept = (await statesBeforeKeep(await _db.database))[row['id']];
    final state = kept ?? confirmedStateObject(row);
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
      // under its successor at the push: resealUnsentOnCurrentKeys).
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
    // file alone still has. It is kept until no unsent row needs it.
    final team = teamLog?.team;
    final adopted = <String, String>{};
    // R12-N7: a file saved before a password change is sealed under a
    // former KEK; what it opens is kept under the current one.
    final former = await _formerKeks();
    try {
      for (final MapEntry(key: dekId, value: wrapped) in keys.entries) {
        if (readDeks.containsKey(dekId)) continue;
        var current = wrapped;
        var dek = _crypto.unwrapDEKOrNull(wrapped, _kek!, dekId);
        for (final kek in former) {
          if (dek != null) break;
          dek = _crypto.unwrapDEKOrNull(wrapped, kek, dekId);
          if (dek != null) {
            current = base64Encode(
              _crypto.wrapDEK(dek, dekId, _kek!, _kekDekId!),
            );
          }
        }
        if (dek == null) continue; // another account's file
        readDeks[dekId] = dek;
        if (team != null &&
            teamLogRefusal == null &&
            TeamLog.mayHoldKey(team, _userId!, dekId)) {
          _deks[dekId] = readDeks[dekId]!;
          _keptOnly.add(dekId);
          adopted[dekId] = current;
        }
      }
      if (adopted.isNotEmpty) await _keepAdoptedKeys(adopted);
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
    // kept for the unsent rows by keepKeysOfUnsent.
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
      final kept = await _keptUnsentDek(dekId);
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
        _deks[ownKeyId] = ownKey;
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
        final tombstone = row['version'] as int;
        // Review c78fd19 (medium): runs after the pull's checkpoint is
        // stored, so a folder this phone could not open threw on every later
        // pull too. It stays deleted now; the push reports the item.
        if (!_crypto.isEncryptedEnvelope(payload)) {
          refused.add(id);
          unopened.add(id);
          continue;
        }
        final sealedWith = _crypto.envelopeDekId(payload);
        // A tombstone sealed with a key a re-key replaced since (kept for
        // the unsent work below it, as in _resealUnsent): the folder comes
        // back under the folder's current key.
        final team = teamLog?.team;
        final replaced = _deks[sealedWith] == null
            ? await _ownWrappedDek(sealedWith) ??
                  await _keptUnsentDek(sealedWith) ??
                  (team == null
                      ? null
                      : await _ownEnvelopeDek(sealedWith, team))
            : null;
        final opening = replaced ?? _deks[sealedWith];
        var dekId = sealedWith;
        if (opening != null && team != null) {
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
        final meta = opening == null || dek == null
            ? null
            : _crypto.openTombstone(
                tombstone,
                (sealedAt) => _crypto.decryptEnvelope(payload, id, sealedAt, {
                  sealedWith: opening,
                }, expectedBlobKind: BlobKind.nodeMeta),
              );
        if (replaced != null) _crypto.zeroize(replaced);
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

    final payload = row['payload'] as Uint8List;
    if (row['object_type'] == 'node' || row['object_type'] == 'entry') {
      await _assertTeamLogAllows(
        id: id,
        objectType: row['object_type'] as String,
        parentRef: row['parent_ref'] as String?,
        payload: payload,
        isDeleted: 1,
      );
    }
    final payloadHash = _crypto.sha256Hex(payload);
    final version = (row['version'] as int) + 1;
    final signature = _crypto.signSyncObject(
      id: id,
      objectType: row['object_type'] as String,
      parentRef: row['parent_ref'] as String?,
      targetUserId: row['target_user_id'] as String?,
      isDeleted: 1,
      version: version,
      payloadHashHex: payloadHash,
      signingSecretKey: _signingSecretKey!,
    );

    await _db.softDelete(
      id,
      version: version,
      payloadHash: payloadHash,
      clientSignature: signature,
    );
  });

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

    _deks[dekId] = dekBytes;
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
      await _resealUnsent();
      await _resealOwnSent();
      await _loadDecryptedData();
    } catch (_) {
      lock();
      rethrow;
    }
  });

  /// Review 1141a20 (R9-G): this phone's unsent folders and items sealed with
  /// a team folder's key the log has since replaced (the folder was re-keyed
  /// meanwhile) are sealed again with its current key, at their version: the
  /// log refuses an old generation, so they were hidden and refused on every
  /// push, for good. As the desktop does after a re-key. A row whose keys
  /// this phone does not hold stays as it is.
  Future<void> resealUnsentOnCurrentKeys() => whileKekFixed(() async {
    _ensureUnlocked();
    await _resealUnsent();
    // (Killed before the reload after a pull: no later one may come.)
    if (await _resealOwnSent()) await _loadDecryptedData();
  });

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

  /// Keys kept for unsent rows ([keepKeysOfUnsent]); a KEK move re-wraps them.
  static const unsentKeysSetting = 'unsent_team_keys';
  static const _unsentKeysSetting = unsentKeysSetting;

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
      final kept = _deks[dekId] == null ? await _keptUnsentDek(dekId) : null;
      final key = _deks[dekId] ?? kept;
      if (key == null) continue;
      keys[dekId] = base64Encode(
        _crypto.wrapDEK(key, dekId, _kek!, _kekDekId!),
      );
      if (kept != null) _crypto.zeroize(kept);
    }
    return keys;
  });

  /// Review c78fd19 (medium): a member holds a team folder's key only through
  /// the admin's access envelope, never under its own KEK (the admin's case),
  /// and the pull that brings a re-key drops that envelope. Its unsent rows
  /// under the replaced key could then not be sealed again and stayed on the
  /// phone for good. So each key sealing an unsent row that this account does
  /// not wrap itself is kept here, under the KEK, until no unsent row needs it.
  ///
  /// Manual stateful-phone 46855934415 (R19): [evenOwn] before a full resync.
  /// The resync takes the server's key rows; a key of this account a
  /// handover re-key retired and the restored server lost went with them,
  /// and the unsent folder sealed with it could not be put back (the export
  /// had no key to read it): lost on every device.
  Future<void> keepKeysOfUnsent({bool evenOwn = false}) =>
      whileKekFixed(() async {
        if (!isUnlocked || _kekDekId == null) return;
        final needed = <String>{};
        for (final row in await _db.getDirtyObjects()) {
          final type = row['object_type'] as String;
          if (type != 'node' && type != 'entry') continue;
          final payload = row['payload'] as Uint8List;
          if (type == 'entry' && _crypto.isCanonicalEntryPayload(payload)) {
            needed.add(_crypto.entryPayloadDekId(payload));
          } else if (type == 'node' && _crypto.isEncryptedEnvelope(payload)) {
            needed.add(_crypto.envelopeDekId(payload));
          }
        }
        final raw = await _db.getSetting(_unsentKeysSetting);
        final kept = raw == null
            ? <String, dynamic>{}
            : jsonDecode(raw) as Map<String, dynamic>;
        final before = jsonEncode(kept);
        kept.removeWhere(
          (dekId, _) => !needed.contains(dekId) && !_keptOnly.contains(dekId),
        );
        for (final dekId in needed) {
          final key = _deks[dekId];
          if (key == null || kept.containsKey(dekId)) continue;
          // The key row of the folder is its admin's: this account's KEK opens
          // it only when this account is that admin.
          final own = evenOwn ? null : await _ownWrappedDek(dekId);
          if (own != null) {
            _crypto.zeroize(own);
            continue;
          }
          kept[dekId] = base64Encode(
            _crypto.wrapDEK(key, dekId, _kek!, _kekDekId!),
          );
        }
        final after = jsonEncode(kept);
        if (after != before) await _db.setSetting(_unsentKeysSetting, after);
      });

  /// R11-P0-3: team keys an imported file brought back ([adopted], dek id ->
  /// wrap under the current KEK), kept like [keepKeysOfUnsent]'s until no
  /// unsent row needs them.
  Future<void> _keepAdoptedKeys(Map<String, String> adopted) async {
    final raw = await _db.getSetting(_unsentKeysSetting);
    final kept = raw == null
        ? <String, dynamic>{}
        : jsonDecode(raw) as Map<String, dynamic>;
    kept.addAll(adopted);
    await _db.setSetting(_unsentKeysSetting, jsonEncode(kept));
  }

  /// [dekId] kept by [keepKeysOfUnsent], or null (a KEK changed since).
  Future<Uint8List?> _keptUnsentDek(String dekId) async {
    final raw = await _db.getSetting(_unsentKeysSetting);
    final wrapped = raw == null ? null : (jsonDecode(raw) as Map)[dekId];
    if (wrapped is! String || _kek == null) return null;
    try {
      return _crypto.unwrapDEK(base64Decode(wrapped), _kek!, dekId);
    } catch (_) {
      return null;
    }
  }

  /// [dekId] opened from an access envelope addressed to this account, while
  /// the phone still holds it (the log moved on before the objects were
  /// pulled), or null. Only for this account's own unsent ciphertext: the
  /// caller decrypts with it, which fails for any other key.
  Future<Uint8List?> _ownEnvelopeDek(String dekId, TeamState team) async {
    final sk = _encryptionSecretKey;
    if (sk == null || _userId == null) return null;
    for (final row in await _db.getObjectsByType('envelope')) {
      if (row['parent_ref'] != dekId || row['target_user_id'] != _userId)
        continue;
      final sender = team.members[row['signer_id'] as String? ?? ''];
      if (sender == null) continue;
      final payload = row['payload'] as Uint8List;
      try {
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
        return _crypto.openAccessEnvelope(
          payload,
          sk,
          hexToBytes(sender.encryptionPk),
        );
      } catch (_) {
        continue; // A damaged or old-identity envelope supplies no key.
      }
    }
    return null;
  }

  /// For the unsent delete [row], under the replaced key [sealed] of a team
  /// folder whose current key is not held here: the newest key of that folder
  /// this account made and opens, or null (it stays on [sealed], as before).
  /// As the desktop's newest_held (vault/misplaced.py): in its own folder a
  /// delete waits for no key and stays (R18-H3); where another device moved
  /// it, it took what the user wrote along under a key a removed member
  /// holds. An envelope of a replaced key ([_ownEnvelopeDek]) is judged by
  /// nobody, any member could have made it: nothing is sealed with its key.
  Future<(String, Uint8List)?> _newestHeld(
    Map<String, dynamic> row,
    String sealed,
    TeamState team,
  ) async {
    final home = team.dekIndex[sealed]?[0] as String?;
    if (home == null || row['id'] == home) return null;
    final rows = {
      for (final r in await _db.getAllObjects()) r['id'] as String: r,
    };
    if (teamFolderAbove(rows, team, row['parent_ref'] as String?) == home) {
      return null;
    }
    final line = [for (final gen in team.folders[home]!) gen[0]];
    // The last is the current one: the core said it is not held.
    for (var at = line.length - 2; line[at] != sealed; at--) {
      final key = await _ownWrappedDek(line[at]);
      if (key != null) return (line[at], key);
    }
    return null;
  }

  Future<void> _resealUnsent() async {
    final team = teamLog?.team;
    if (team == null || _signingSecretKey == null) return;
    // Review 8bc70f7 M8: the held keys and the whole team went to the core
    // again for each unsent write. Opening a replaced key adds none to _deks.
    final held = _deks.keys.toList();
    for (final row in await _db.getDirtyObjects()) {
      final type = row['object_type'] as String;
      if (type != 'node' && type != 'entry') continue;
      // I8: an unsent delete too. It takes the item's contents along, the
      // user's own unsent edit among them, and went out (by "keep mine")
      // under the key a member removed meanwhile still holds.
      final deleted = row['is_deleted'] == 1;
      final payload = row['payload'] as Uint8List;
      final isEntry = type == 'entry';
      if (isEntry
          ? !_crypto.isCanonicalEntryPayload(payload)
          : !_crypto.isEncryptedEnvelope(payload)) {
        continue;
      }
      final sealed = isEntry
          ? _crypto.entryPayloadDekId(payload)
          : _crypto.envelopeDekId(payload);
      // The shared core decides (capability review run 365), as on the
      // desktop and web: the folder's current key, only if the log lets this
      // account hold it and it is held (only once the log is trusted,
      // _loadDEKs). A revoked account opens no replaced key.
      final to =
          (syncCore('reseal_targets', {
                        'team': syncCoreTeam(
                          team,
                          _userId ?? '',
                          keys: [sealed],
                        ),
                        'held': held,
                        'keys': [sealed],
                      })
                      as List)
                  .first
              as Map;
      // 'wait': the folder's new key is not here; the push refuses the row
      // under the replaced key (assertTrustedTeamWrites) and it stays queued.
      final newest = deleted && to['send'] == 'wait'
          ? await _newestHeld(row, sealed, team)
          : null;
      if (to['send'] != 'reseal' && newest == null) continue;
      final current = newest?.$1 ?? to['key'] as String;
      final currentKey = newest?.$2 ?? _deks[current]!;
      // The log lets no one hold a replaced generation, so it is not in
      // _deks: opened here, from this account's own wrap (the admin) or the
      // envelope it was given (a member), for its own unsent ciphertext only.
      final old = _deks[sealed] == null
          ? await _ownWrappedDek(sealed) ??
                await _keptUnsentDek(sealed) ??
                await _ownEnvelopeDek(sealed, team)
          : null;
      final key = old ?? _deks[sealed];
      if (key == null) {
        if (newest != null) _crypto.zeroize(newest.$2);
        continue;
      }
      final id = row['id'] as String;
      final version = row['version'] as int;
      final resealed = _sealAgain(
        row,
        {sealed: key},
        current,
        currentKey,
        version,
      );
      if (old != null) _crypto.zeroize(old);
      if (newest != null) _crypto.zeroize(newest.$2);
      if (resealed == null) continue;
      final payloadHash = _crypto.sha256Hex(resealed);
      await _db.upsertObject(
        id: id,
        keyOnly: await isKeyOnly(await _db.database, row),
        objectType: type,
        payload: resealed,
        ownerId: row['owner_id'] as String?,
        parentRef: row['parent_ref'] as String?,
        targetUserId: row['target_user_id'] as String?,
        version: version,
        commitSeq: row['commit_seq'] as int?,
        isDeleted: deleted ? 1 : 0,
        payloadHash: payloadHash,
        clientSignature: _crypto.signSyncObject(
          id: id,
          objectType: type,
          parentRef: row['parent_ref'] as String?,
          targetUserId: row['target_user_id'] as String?,
          isDeleted: deleted ? 1 : 0,
          version: version,
          payloadHashHex: payloadHash,
          signingSecretKey: _signingSecretKey!,
        ),
        queued: true,
        writePolicy: row['write_policy'] as String?,
        accessLevel: row['access_level'] as String?,
      );
    }
  }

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
    for (final MapEntry(key: id, value: row) in rows.entries) {
      if (row['is_deleted'] == 1) continue;
      if (row['queued'] == 1) {
        if (!await isKeyOnly(db, row)) continue;
        if (serverHolds((await queuedBaseOf(db, id))!) &&
            teamLogWriteRefusal(team, _userId!, row, rows) == null) {
          continue;
        }
        await _db.withdrawKeyOnly(id);
        changed = true;
        continue;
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
      final version = (row['version'] as int) + 1;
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
          replacesVersion: row['version'] as int,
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
    if (signer != null) return signer == _userId;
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
  /// [dekId] ([dek]) at [version]: an item's two parts whole, every key in
  /// them kept (a deleted one keeps its version). Null when it is not this
  /// account's ciphertext under that key: left as it is.
  Uint8List? _sealAgain(
    Map<String, dynamic> row,
    Map<String, Uint8List> keys,
    String dekId,
    Uint8List dek,
    int version,
  ) {
    final id = row['id'] as String;
    final payload = row['payload'] as Uint8List;
    final from = row['version'] as int;
    final isEntry = row['object_type'] == 'entry';
    try {
      if ((row['is_deleted'] as int? ?? 0) == 1) {
        return _crypto.resealTombstone(
          payload,
          id,
          from,
          keys,
          dek,
          dekId,
          isEntry: isEntry,
        );
      }
      if (isEntry) {
        final (meta, data) = _crypto.decryptEntryParts(payload, id, from, keys);
        return _crypto.encryptEntryPayload(meta, data, dek, dekId, id, version);
      }
      return _crypto.encryptEnvelope(
        _crypto.decryptEnvelope(
          payload,
          id,
          from,
          keys,
          expectedBlobKind: BlobKind.nodeMeta,
        ),
        dek,
        dekId,
        id,
        version,
        BlobKind.nodeMeta,
      );
    } catch (_) {
      return null;
    }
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

    _deks[dekId] = dekBytes;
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
