/// Taking over a password change made on another device (review 2052248,
/// finding 1): the local DEK wraps move from the previous KEK to the server's
/// current KEK in place (same version, dirty flag kept), so the local vault
/// stays readable and nothing is lost.
library;

import 'dart:typed_data';

import 'crypto_service.dart';

/// The crypto operations the rekey needs (real libsodium in the app, a fake
/// in `flutter test` where libsodium is not available).
abstract class DekRekeyCrypto {
  /// The raw DEK, or null when [kek] does not open the wrap.
  Uint8List? tryUnwrap(Uint8List payload, Uint8List kek, String dekId, int version);

  Uint8List wrap(Uint8List dek, String dekId, Uint8List kek, int version);

  String sha256Hex(Uint8List data);

  /// Signature of [row] with its new [payloadHashHex].
  Uint8List sign(Map<String, dynamic> row, String payloadHashHex);

  void zeroize(Uint8List bytes);
}

class CryptoServiceRekey implements DekRekeyCrypto {
  CryptoServiceRekey(this._crypto, this._kekDekId, this._signingSecretKey);

  final CryptoService _crypto;
  final String _kekDekId;
  final Uint8List? _signingSecretKey;

  @override
  Uint8List? tryUnwrap(Uint8List payload, Uint8List kek, String dekId, int version) {
    try {
      return _crypto.unwrapDEK(payload, kek, dekId, version: version);
    } catch (_) {
      return null;
    }
  }

  @override
  Uint8List wrap(Uint8List dek, String dekId, Uint8List kek, int version) =>
      _crypto.wrapDEK(dek, dekId, kek, _kekDekId, version: version);

  @override
  String sha256Hex(Uint8List data) => _crypto.sha256Hex(data);

  @override
  Uint8List sign(Map<String, dynamic> row, String payloadHashHex) {
    final key = _signingSecretKey;
    if (key == null) throw StateError('Signing key required to re-sign a DEK');
    return _crypto.signSyncObject(
      id: row['id'] as String,
      objectType: 'dek',
      parentRef: row['parent_ref'] as String?,
      targetUserId: row['target_user_id'] as String?,
      isDeleted: row['is_deleted'] as int? ?? 0,
      version: row['version'] as int? ?? 1,
      payloadHashHex: payloadHashHex,
      signingSecretKey: key,
    );
  }

  @override
  void zeroize(Uint8List bytes) => _crypto.zeroize(bytes);
}

bool _isLiveDek(Map<String, dynamic> row) =>
    row['object_type'] == 'dek' && row['is_deleted'] != 1;

/// The owner is the server's word (review 7c10379): what this account signed
/// is its own too.
bool _isOwnDek(Map<String, dynamic> row, String? userId) {
  final ownerId = row['owner_id'] as String?;
  return _isLiveDek(row) &&
      (ownerId == null ||
          ownerId == 'local' ||
          ownerId == userId ||
          row['signer_id'] == userId);
}

Uint8List _payload(Map<String, dynamic> row) =>
    Uint8List.fromList(row['payload'] as List<int>);

/// The raw DEK of [row], or null: no DEK row, or [kek] does not open it.
Uint8List? _rawDek(
  Map<String, dynamic> row,
  Uint8List kek,
  DekRekeyCrypto crypto,
  bool Function(Uint8List payload) isEnvelope,
) {
  final payload = _isLiveDek(row) ? _payload(row) : null;
  if (payload == null || !isEnvelope(payload)) return null;
  return crypto.tryUnwrap(
    payload,
    kek,
    row['id'] as String,
    row['version'] as int? ?? 1,
  );
}

bool _opens(
  Map<String, dynamic> row,
  Uint8List kek,
  DekRekeyCrypto crypto,
  bool Function(Uint8List payload) isEnvelope,
) {
  final dek = _rawDek(row, kek, crypto, isEnvelope);
  if (dek != null) crypto.zeroize(dek);
  return dek != null;
}

/// Ids of the own DEKs [kek] does not open: they are under another KEK (the
/// previous password's), or no password opens them.
List<String> ownDeksNotUnder({
  required List<Map<String, dynamic>> rows,
  required String? userId,
  required Uint8List kek,
  required DekRekeyCrypto crypto,
  required bool Function(Uint8List payload) isEnvelope,
}) => [
  for (final row in rows)
    if (_isOwnDek(row, userId) &&
        isEnvelope(_payload(row)) &&
        !_opens(row, kek, crypto, isEnvelope))
      row['id'] as String,
];

/// Rows whose DEK wrap moves from [oldKek] (the KEK this vault runs on) to
/// [newKek]. A wrap [newKek] already opens is left alone (resumed or
/// server-rotated), and so is one neither opens: another user's, or an own
/// one no password opens. It stopped the move, and with it every sign-in on
/// this phone (SPEC G4: it is left as it is and stops nothing).
/// Versions, commit_seq and the dirty flag are kept; a dirty row is re-signed
/// because its signature covers the payload hash it will be pushed with.
List<Map<String, dynamic>> planLocalDekRekey({
  required List<Map<String, dynamic>> rows,
  required Uint8List newKek,
  required Uint8List oldKek,
  required DekRekeyCrypto crypto,
  required bool Function(Uint8List payload) isEnvelope,
}) {
  final changed = <Map<String, dynamic>>[];
  for (final row in rows) {
    if (_opens(row, newKek, crypto, isEnvelope)) continue;
    final dek = _rawDek(row, oldKek, crypto, isEnvelope);
    if (dek == null) continue;
    try {
      final version = row['version'] as int? ?? 1;
      final wrapped = crypto.wrap(dek, row['id'] as String, newKek, version);
      final payloadHash = crypto.sha256Hex(wrapped);
      changed.add({
        ...row,
        'payload': wrapped,
        'payload_hash': payloadHash,
        if (row['queued'] == 1)
          'client_signature': crypto.sign(row, payloadHash),
      });
    } finally {
      crypto.zeroize(dek);
    }
  }
  return changed;
}

/// A password change made on this phone: every own DEK the server has,
/// wrapped under [newKek] at the next version and signed, as objects of its
/// one request; and the ids of those that do not open here. The request names
/// them, they stay as they are and do not stop it (SPEC G4). A key not sent
/// yet goes with the next push, under the KEK the phone has by then.
({List<Map<String, dynamic>> objects, List<String> unopened})
planKeyEpochDekRewrap({
  required List<Map<String, dynamic>> rows,
  required String userId,
  required Uint8List oldKek,
  required Uint8List newKek,
  required DekRekeyCrypto crypto,
  required bool Function(Uint8List payload) isEnvelope,
}) {
  final objects = <Map<String, dynamic>>[];
  final unopened = <String>[];
  for (final row in rows) {
    if (!_isOwnDek(row, userId) || row['queued'] == 1) continue;
    final dekId = row['id'] as String;
    final dek = _rawDek(row, oldKek, crypto, isEnvelope);
    if (dek == null) {
      unopened.add(dekId);
      continue;
    }
    try {
      final version = (row['version'] as int? ?? 1) + 1;
      final wrapped = crypto.wrap(dek, dekId, newKek, version);
      final payloadHash = crypto.sha256Hex(wrapped);
      objects.add({
        'id': dekId,
        'object_type': 'dek',
        'payload': wrapped,
        'parent_ref': row['parent_ref'],
        'target_user_id': row['target_user_id'],
        'version': version,
        'is_deleted': 0,
        'payload_hash': payloadHash,
        'signature': crypto.sign({
          ...row,
          'version': version,
          'is_deleted': 0,
        }, payloadHash),
        'write_policy': row['write_policy'] as String? ?? 'owner_only',
      });
    } finally {
      crypto.zeroize(dek);
    }
  }
  return (objects: objects, unopened: unopened);
}
