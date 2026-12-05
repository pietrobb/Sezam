// The shared sync core (core/, Rust): the sync decisions the desktop and the
// web make with the same crate (docs/SYNC_SINGLE_SOURCE.md 4b). Built and
// bundled by hook/build.dart; one JSON entry point, as in the other bindings.
import 'dart:convert';
import 'dart:ffi';

import 'package:ffi/ffi.dart';
import 'package:flutter/foundation.dart' show visibleForTesting;

import 'team_log.dart';

@Native<Pointer<Utf8> Function(Pointer<Utf8>, Pointer<Utf8>)>(
  symbol: 'sezam_sync_core_call',
  assetId: 'package:sezam_mobile/services/sync_core.dart',
)
external Pointer<Utf8> _call(Pointer<Utf8> op, Pointer<Utf8> input);

@Native<Void Function(Pointer<Utf8>)>(
  symbol: 'sezam_sync_core_free',
  assetId: 'package:sezam_mobile/services/sync_core.dart',
)
external void _free(Pointer<Utf8> answer);

/// The verified team log as the core reads it (core/src/reseal.rs): each
/// folder's keys, oldest first, and the keys the log lets [userId] hold.
///
/// With [keys], only the folders that name one of them: the log names a key
/// in one folder only, and the core's answer about a key reads that folder
/// alone (review 8bc70f7 M8: each unsent write sent every folder of the team).
Map<String, Object?> syncCoreTeam(
  TeamState team,
  String userId, {
  Iterable<String>? keys,
}) {
  final folders = keys == null
      ? team.folders
      : {
          for (final folder in {
            for (final key in keys)
              if (team.dekIndex[key] != null) team.dekIndex[key]![0] as String,
          })
            if (team.folders[folder] != null) folder: team.folders[folder]!,
        };
  return {
    'folders': {
      for (final e in folders.entries)
        e.key: [for (final gen in e.value) gen[0]],
    },
    'may_hold': [
      for (final gens in folders.values)
        for (final gen in gens)
          if (TeamLog.mayHoldKey(team, userId, gen[0])) gen[0],
    ],
  };
}

/// The core this app is built for (core/Cargo.toml); the bundled library
/// must answer the same to `version` (R11-P1-6, as the desktop's
/// sezam.teamlog.CORE_VERSION).
const syncCoreVersion = '0.3.0';

/// The core refused an input (or failed inside: "internal"). An [Exception]
/// (review 11 R11-P1-6): as a StateError it passed every `on Exception`, so a
/// refusal in the pull before a push held the personal tree's rows back.
class SyncCoreRefusal implements Exception {
  SyncCoreRefusal(this.message);

  final String message;

  @override
  String toString() => message;
}

/// Told each operation asked (mobile/test/core_differential_test.dart: a
/// client function answers through the core, R11-P2-2).
@visibleForTesting
void Function(String op)? syncCoreAsked;

/// Run one core operation; throws [SyncCoreRefusal] on a refused input.
Object? syncCore(String op, Map<String, Object?> args) {
  syncCoreAsked?.call(op);
  // Encoded before anything is allocated: an input jsonEncode cannot take
  // throws here and leaks nothing (R11-P1-6: opPtr leaked).
  final input = jsonEncode(args);
  final opPtr = op.toNativeUtf8();
  final inputPtr = input.toNativeUtf8();
  try {
    final answer = _call(opPtr, inputPtr);
    final String text;
    try {
      text = answer.toDartString();
    } finally {
      _free(answer);
    }
    final out = jsonDecode(text) as Map<String, Object?>;
    if (out.containsKey('error')) {
      throw SyncCoreRefusal('sync core $op: ${out['error']}');
    }
    return out['ok'];
  } finally {
    malloc.free(opPtr);
    malloc.free(inputPtr);
  }
}

/// At start: the bundled core is the one this app is built for, or the app
/// does not start (StartupErrorApp names it).
void checkSyncCoreVersion() {
  final bundled = syncCore('version', {});
  if (bundled != syncCoreVersion) {
    throw SyncCoreRefusal(
      'sezam-sync-core $bundled is bundled, this Sezam needs $syncCoreVersion',
    );
  }
}
