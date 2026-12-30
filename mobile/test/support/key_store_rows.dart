// The documented format of a phone key_store row
// (docs/TECHNICKA_DOKUMENTACIA.md, R1), read independently of
// lib/services/key_store.dart: the real-server key store tests check with it
// which KEK opens each kept row.

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto_pkg;
import 'package:sezam_mobile/services/crypto_service.dart';

Uint8List _subkey(Uint8List kek, String context) => Uint8List.fromList(
  crypto_pkg.Hmac(crypto_pkg.sha256, kek).convert(utf8.encode(context)).bytes,
);

/// The key of a key_store row under [kek], or null: XChaCha20-Poly1305 under
/// HMAC(KEK, wrap context), the AAD binding id, KEK id, source and binding,
/// and an HMAC over AAD || key (docs/TECHNICKA_DOKUMENTACIA.md, R1).
Uint8List? openKeptRow(Map<String, Object?> row, Uint8List kek) {
  List<int> field(Object? value) {
    final raw = value == null ? const <int>[] : utf8.encode(value as String);
    final n = raw.length;
    return [
      value == null ? 0 : 1,
      (n >> 24) & 0xff,
      (n >> 16) & 0xff,
      (n >> 8) & 0xff,
      n & 0xff,
      ...raw,
    ];
  }

  final aad = Uint8List.fromList([
    ...utf8.encode('sezam/key-store/wrap/v1'),
    for (final column in [
      'id',
      'kek_id',
      'source',
      'team_genesis',
      'team_folder',
      'team_author',
    ])
      ...field(row[column]),
  ]);
  final crypto = CryptoService();
  final blob = row['wrapped']! as Uint8List;
  final n = crypto.aeadNonceBytes;
  final Uint8List raw;
  try {
    raw = crypto.aeadDecrypt(
      ciphertext: Uint8List.sublistView(blob, n),
      additionalData: aad,
      nonce: Uint8List.sublistView(blob, 0, n),
      key: _subkey(kek, 'sezam/key-store/wrap/v1'),
    );
  } catch (_) {
    return null;
  }
  final mac = crypto_pkg.Hmac(
    crypto_pkg.sha256,
    _subkey(kek, 'sezam/key-store/mac/v1'),
  ).convert([...aad, ...raw]).toString();
  return mac == row['key_mac'] ? raw : null;
}
