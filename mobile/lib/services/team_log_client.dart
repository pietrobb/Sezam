// The phone follows the organisation's signed team log (TL5;
// docs/DESIGN_TEAM_LOG.md §4.3, §6), as the desktop and the browser do.
//
// Each pull brings the replayed log up to the server's announced head
// (GET /api/team-log?since, pages); the head this phone saw is part of the
// encrypted sync checkpoint, so a server whose log is gone, shorter, forked
// or of another genesis is refused (TEAM LOG MISMATCH). The records are kept
// in a setting and replayed (signatures checked) when the vault unlocks.

import 'dart:convert';
import 'dart:math' show min;
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'sync_core.dart';
import 'write_authority.dart';
import 'team_log.dart';

const teamLogRecordsSetting = 'team_log_records';

/// Review 2 of d14-tl: a fork refused for a lost change of another account
/// says this; its author may never make it again (it handed the admin role
/// away for good, or its user discarded it).
const forkAuthorRemakes = 'once its author makes that change again';

/// Review 2 of d14-tl (desktop: team_log_fork.follow_server): the admins at
/// the head of the served records ([admins]: user id, fingerprint) and the
/// hashes of the lost records of other accounts whose change is not on the
/// server's side ([giveUp]): what "Nasledovať denník servera" gives up.
class TeamLogFollowServer {
  TeamLogFollowServer(this.admins, this.giveUp);
  final List<(String, String)> admins;
  final List<String> giveUp;
}

/// The plan of [TeamLogFollowServer] for [local] and [served] (records that
/// do not replay throw, as on any pull). This account's own lost changes are
/// never given up (the core makes them again).
TeamLogFollowServer teamLogFollowServerPlan(
  TeamLog log,
  List<Map<String, dynamic>> local,
  List<Map<String, dynamic>> served,
  String? ownUserId,
) {
  final team = log.replay(served);
  final admins = [
    for (final e in team.members.entries)
      if (TeamLog.isAdmin(team, e.key))
        (
          e.key,
          sha256.convert([
            ...TeamLog.fromHex(e.value.signingPk),
            ...TeamLog.fromHex(e.value.encryptionPk),
          ]).toString(),
        ),
  ]..sort((a, b) => a.$2.compareTo(b.$2));
  final mine = [for (final r in local) TeamLog.recordHash(r)];
  final theirs = [for (final r in served) TeamLog.recordHash(r)];
  var fork = min(mine.length, theirs.length);
  for (var i = 0; i < fork; i++) {
    if (mine[i] != theirs[i]) {
      fork = i;
      break;
    }
  }
  final made = {
    for (final (i, r) in served.indexed.skip(fork))
      TeamLog.changeKey(TeamLog.parseBody(r['body'], i)),
  };
  final giveUp = <String>[];
  for (final (i, r) in local.indexed.skip(fork)) {
    final body = TeamLog.parseBody(r['body'], i);
    if (body['author'] != ownUserId &&
        !made.contains(TeamLog.changeKey(body))) {
      giveUp.add(mine[i]);
    }
  }
  return TeamLogFollowServer(admins, giveUp);
}

/// The hashes of the lost re-keys nobody makes again (desktop: team_log_fork.
/// _settled_there, which says why): the admin this phone's own copy names
/// keyed the folder on the server's side after the fork, or the folder waits
/// for no re-key there ([team]: that side's replay).
Set<String> _settledThere(
  LocalTeamLog local,
  List<Map<String, dynamic>> served,
  TeamState team,
) {
  final lost = {
    for (final (i, r) in local.records.indexed)
      TeamLog.recordHash(r): TeamLog.parseBody(r['body'], i),
  };
  final keyed = <Object?>{};
  for (final (i, r) in served.indexed) {
    if (lost.containsKey(TeamLog.recordHash(r))) continue;
    final body = TeamLog.parseBody(r['body'], i);
    if (!TeamLog.isAdmin(local.team, body['author'] as String)) continue;
    if (body['type'] == 'folder.key') {
      keyed.add((body['data'] as Map)['folder']);
    }
  }
  if (team.members.keys.every(
    (id) => !TeamLog.isAdmin(team, id) || TeamLog.isAdmin(local.team, id),
  )) {
    keyed.addAll(
      team.folders.keys.where(
        (f) => TeamLog.maySeal(team, f) && team.formerAdmins[f] == null,
      ),
    );
  }
  return {
    for (final MapEntry(key: hash, value: body) in lost.entries)
      if (body['type'] == 'folder.key' &&
          keyed.contains((body['data'] as Map)['folder']))
        hash,
  };
}

const teamLogPages = 1000;
const forgetPinMinChars = 16;

// Independent of the replaceable vault DB and password/identity keys. This is
// device-local trust, not the portable encrypted account anchor.
const _trustStorage = FlutterSecureStorage(
  aOptions: AndroidOptions(encryptedSharedPreferences: true),
  iOptions: IOSOptions(
    accessibility: KeychainAccessibility.first_unlock_this_device,
  ),
);

String _genesisHash(Object? value) {
  if (value is! String || !RegExp(r'^[0-9a-f]{64}$').hasMatch(value)) {
    throw TeamLogMismatch('has an invalid confirmed genesis');
  }
  return value;
}

String? provisioningGenesis(String fragment) {
  if (fragment.isEmpty) return null; // Legacy QR without a team log.
  final fields = Uri.splitQueryString(fragment);
  if (fields.length != 1 ||
      !fields.containsKey('g') ||
      fragment.contains('&')) {
    throw TeamLogMismatch('has an invalid QR genesis fragment');
  }
  return _genesisHash(fields['g']);
}

({String token, String? genesis}) invitationDetails(
  String input,
  String serverUrl,
) {
  final uri = Uri.parse(input.trim());
  String token;
  if (uri.hasScheme) {
    final server = Uri.parse(serverUrl);
    if ((uri.scheme != 'http' && uri.scheme != 'https') ||
        uri.origin != server.origin ||
        uri.userInfo.isNotEmpty ||
        uri.path.replaceFirst(RegExp(r'/$'), '') !=
            server.path.replaceFirst(RegExp(r'/$'), '')) {
      throw const FormatException('Invitation belongs to another server');
    }
    final values = uri.queryParametersAll['invite'];
    if (values == null || values.length != 1) {
      throw const FormatException('Missing or ambiguous invitation token');
    }
    token = values.single;
  } else {
    if (uri.hasAuthority || uri.hasQuery)
      throw const FormatException('Invalid invitation');
    token = uri.path;
  }
  if (token.isEmpty || RegExp(r'\s').hasMatch(token)) {
    throw const FormatException('Invalid invitation token');
  }
  return (token: token, genesis: provisioningGenesis(uri.fragment));
}

// INV-7 (capability run 411): trust this phone keeps that cannot be read
// refuses the team (local_damaged), never the unlock, and is no password
// error; the founder confirmed again replaces it (confirmTeamFounder).
TeamLogMismatch _unreadableTrust(String what, Object error) => TeamLogMismatch(
  "anchor held on this phone cannot be read ($what: $error); confirming the team's founder "
      'again (Settings → Team trust) replaces it',
  'local_damaged',
);

Future<String?> readConfirmedTeamGenesis(String userId) async {
  final raw = await _trustStorage.read(
    key: 'sezam_confirmed_team_genesis:$userId',
  );
  if (raw == null) return null;
  try {
    final value = jsonDecode(raw) as Map<String, dynamic>;
    if (value['user_id'] != userId)
      throw const FormatException('another account');
    return _genesisHash(value['genesis_hash']);
  } catch (e) {
    throw _unreadableTrust('confirmed genesis', e);
  }
}

/// [replaceUnreadable]: the founder confirmed again on purpose replaces a pin
/// or a list of left genesis hashes that cannot be read.
Future<void> confirmTeamGenesis(
  String userId,
  String genesis, {
  void Function()? beforeWrite,
  bool replaceUnreadable = false,
}) async {
  _genesisHash(genesis);
  String? previous;
  try {
    previous = await readConfirmedTeamGenesis(userId);
  } on TeamLogMismatch {
    if (!replaceUnreadable) rethrow;
  }
  if (previous != null && previous != genesis) {
    throw TeamLogMismatch('conflicts with the confirmed genesis');
  }
  beforeWrite?.call();
  await _trustStorage.write(
    key: 'sezam_confirmed_team_genesis:$userId',
    value: jsonEncode({'user_id': userId, 'genesis_hash': genesis}),
  );
  // Confirmed again on purpose (invitation, QR, founder): no longer left.
  List<String>? forgotten;
  try {
    forgotten = await readForgottenTeamGenesis(userId);
  } on TeamLogMismatch {
    if (!replaceUnreadable) rethrow;
  }
  if (forgotten == null || forgotten.contains(genesis)) {
    await _writeForgottenTeamGenesis(
      userId,
      (forgotten ?? const []).where((g) => g != genesis),
    );
  }
  if (replaceUnreadable) {
    try {
      await readAccountTeamGenesis(userId);
    } on TeamLogMismatch {
      // Noted again from the account keys at the next unlock.
      await _trustStorage.delete(key: _accountAnchorKey(userId));
    }
  }
}

// Review c78fd19 (medium): genesis hashes this phone left on purpose
// (SyncService.forgetTeamLogPin). The account bundle on the server may still
// name one; it is then not pinned again from there.
Future<List<String>> readForgottenTeamGenesis(String userId) async {
  final raw = await _trustStorage.read(
    key: 'sezam_forgotten_team_genesis:$userId',
  );
  if (raw == null) return const [];
  try {
    final value = jsonDecode(raw) as Map<String, dynamic>;
    if (value['user_id'] != userId)
      throw const FormatException('another account');
    return [for (final g in value['genesis'] as List) _genesisHash(g)];
  } catch (e) {
    throw _unreadableTrust('genesis hashes this phone left', e);
  }
}

/// [readForgottenTeamGenesis], or null while it cannot be read.
Future<List<String>?> _readableForgottenTeamGenesis(String userId) async {
  try {
    return await readForgottenTeamGenesis(userId);
  } on TeamLogMismatch {
    return null;
  }
}

Future<void> _writeForgottenTeamGenesis(
  String userId,
  Iterable<String> genesis,
) async {
  final key = 'sezam_forgotten_team_genesis:$userId';
  final list = genesis.toSet().toList()..sort();
  if (list.isEmpty) {
    await _trustStorage.delete(key: key);
  } else {
    await _trustStorage.write(
      key: key,
      value: jsonEncode({'user_id': userId, 'genesis': list}),
    );
  }
}

/// Leave [genesis]: remembered as left, the confirmed pin removed.
Future<void> forgetConfirmedTeamGenesis(
  String userId,
  Iterable<String> genesis,
) async {
  // An unreadable list is replaced, never in the way of leaving (run 411).
  await _writeForgottenTeamGenesis(userId, [
    ...?await _readableForgottenTeamGenesis(userId),
    ...genesis,
  ]);
  await _trustStorage.delete(key: 'sezam_confirmed_team_genesis:$userId');
}

/// The core's {note, pin, conflict} for [genesis] named by account keys
/// (core/src/teamlog/local.rs anchor_pin, capability run 709). [held]: the
/// copy and checkpoint this phone holds (VaultService.heldTeamLogPins).
/// Capability runs 411/412: a pin or list that cannot be read pins nothing
/// and never fails the unlock; the team is refused where it is used
/// (local_damaged) until the founder is confirmed again.
Future<Map> anchorPin(
  String userId,
  String? genesis,
  Map<String, Object?> held,
) async {
  var unreadable = held['unreadable'] as String?;
  Future<T?> trust<T>(Future<T?> Function(String) read) async {
    try {
      return await read(userId);
    } on TeamLogMismatch catch (e) {
      unreadable ??= e.detail;
      return null;
    }
  }

  final forgotten = await trust(readForgottenTeamGenesis);
  final confirmed = await trust(readConfirmedTeamGenesis);
  return syncCore('team_log_anchor_pin', {
        'unreadable': unreadable,
        'anchor': genesis,
        'forgotten': forgotten ?? const <String>[],
        'confirmed': confirmed,
        'pins': held['pins'] ?? const [],
        'held': held['held'],
      })
      as Map;
}

/// Keys this phone is taking: noted and pinned as at unlock, but a genesis
/// that conflicts with what this phone pins or holds refuses them before
/// anything is written.
Future<void> importAccountTeamGenesis(
  String userId,
  String genesis, {
  Map<String, Object?> held = const {},
}) async {
  _genesisHash(genesis);
  if ((await anchorPin(userId, genesis, held))['conflict'] == true) {
    throw TeamLogMismatch(
      'names another genesis than the account keys (another server, or a log left elsewhere)',
      'anchor_conflict',
    );
  }
  await recordAccountTeamGenesis(userId, genesis, held: held);
}

/// Capability run 416: the anchor this phone's own keys named, before the
/// server's keys named another, stays pinned as the core says.
Future<void> keepAccountTeamGenesis(
  String userId,
  String genesis, {
  Map<String, Object?> held = const {},
}) async {
  _genesisHash(genesis);
  if ((await anchorPin(userId, genesis, held))['pin'] == true) {
    await confirmTeamGenesis(userId, genesis);
  }
}

// INV-7: the genesis the account keys name, noted at every unlock from the
// keys just opened (ACCOUNT_ANCHOR_META in team_log_local.py); absent while
// they name none or one this phone left.
String _accountAnchorKey(String userId) => 'sezam_account_team_anchor:$userId';

/// What opening the account keys writes here for [userId]
/// ([recordAccountTeamGenesis]): the genesis they name and its pin.
List<String> accountTrustKeys(String userId) => [
  'sezam_confirmed_team_genesis:$userId',
  _accountAnchorKey(userId),
];

/// At unlock: note the genesis the account keys name ([genesis], null: none)
/// and pin it as the core says. Never refuses: a conflict is refused where
/// the team is used, as anchor_conflict (VaultService).
Future<void> recordAccountTeamGenesis(
  String userId,
  String? genesis, {
  Map<String, Object?> held = const {},
}) async {
  if (genesis != null) _genesisHash(genesis);
  final to = await anchorPin(userId, genesis, held);
  final note = to['note'] as String?;
  if (note == null) {
    await _trustStorage.delete(key: _accountAnchorKey(userId));
    return;
  }
  // Pinned first: a store that fails there leaves an import's keys untaken
  // with nothing written (sezam_key_import_crash_test).
  if (to['pin'] == true) await confirmTeamGenesis(userId, note);
  await _trustStorage.write(
    key: _accountAnchorKey(userId),
    value: jsonEncode({'user_id': userId, 'genesis_hash': note}),
  );
}

/// The genesis [recordAccountTeamGenesis] noted, unless this phone left it since.
Future<String?> readAccountTeamGenesis(String userId) async {
  final raw = await _trustStorage.read(key: _accountAnchorKey(userId));
  if (raw == null) return null;
  final String genesis;
  try {
    final value = jsonDecode(raw) as Map<String, dynamic>;
    if (value['user_id'] != userId)
      throw const FormatException('another account');
    genesis = _genesisHash(value['genesis_hash']);
  } catch (e) {
    throw _unreadableTrust('account anchor', e);
  }
  return (await readForgottenTeamGenesis(userId)).contains(genesis)
      ? null
      : genesis;
}

// Review c78fd19: the way out once the team's log is lost for good. INV-8:
// every offer is marked as a risk (RISK_MARKER in team_log_local.py).
const lostTeamLogHint =
    '. RISK: a hostile server can cause this on purpose (drop its log, serve a new genesis) '
    'so that this phone drops its pin. Only if your admin confirms out of band that the team\'s log '
    'is lost for good (another server, a reseed), '
    'Settings → "Zabudnúť pripnutý tímový denník" leaves it on this phone';

void requireConfirmedGenesis(String? confirmed, String? actual) {
  if (confirmed != null && confirmed != actual) {
    throw TeamLogMismatch('does not match the confirmed genesis');
  }
}

// INV-7 (docs/ROOT_CAUSE_PLAN.md): why this phone refuses the server's team
// log, and for which causes "Zabudnúť pripnutý tímový denník" is offered: only
// where the log is missing or a new one starts (another server, a reseed); a
// fork, a log going back or one that does not replay is a lying server, never
// forgotten. The core's list (core/src/teamlog/follow.rs, U7b), as the
// desktop and the page take it (tests/vectors/team_log_mismatch.json).
final Map<String, bool> teamLogMismatchForget = {
  for (final e in (syncCore('team_log_mismatch_causes', {}) as Map).entries)
    e.key as String: e.value as bool,
};

class TeamLogMismatch implements Exception {
  /// [cause] is a key of [teamLogMismatchForget] (none: this phone's own
  /// state, never offered); [offersForget] and the hint follow from it alone.
  TeamLogMismatch(this.detail, [this.cause]) {
    if (cause != null && !teamLogMismatchForget.containsKey(cause)) {
      throw ArgumentError.value(
        cause,
        'cause',
        'unknown team log mismatch cause',
      );
    }
  }
  final String detail;
  final String? cause;

  bool get offersForget => cause != null && teamLogMismatchForget[cause]!;

  @override
  String toString() =>
      "TEAM LOG MISMATCH: the server's team log $detail${offersForget ? lostTeamLogHint : ''}";
}

/// R13 i17: why a phone without the account's vault does not sign in while the
/// server lacks the log the account keys name, and what the user waits for. The
/// offer to forget ([lostTeamLogHint]) names Settings, which such a phone does
/// not have, and nothing here is to be forgotten: the sign-in leaves no pin.
/// A log this phone confirmed before is another matter: no wait ends that.
String teamLogSignInRefusal(TeamLogMismatch refusal) =>
    refusal.cause == 'anchor_conflict'
    ? 'heslo je spravne, ale kluce uctu menuju iny timovy dennik, nez aky ma '
          'tento telefon potvrdeny (z QR kodu, pozvanky alebo skorsieho '
          'pokusu). RISK: zly server to vie sposobit naschval. Over s adminom '
          'mimo servera, ktory dennik plati'
    : refusal.offersForget
    ? 'server teraz neposkytuje timovy dennik, ktory menuju kluce tvojho uctu '
          '(${refusal.detail}). Pockaj, kym ho tam admin vrati: staci, ak na '
          'svojom desktope spusti "sezam pull". Potom sa prihlas znova. '
          'RISK: zly server to vie sposobit naschval. Len ak ti admin mimo '
          'servera potvrdi, ze dennik je strateny natrvalo a tim ma novy: na '
          'inom zariadeni tohto uctu ho potvrd a zverejni s novym heslom '
          '(desktop: "sezam team-log publish-anchor"), potom sa tu prihlas '
          'novym heslom'
    : '$refusal';

/// A change the log refuses: never queued, the server would refuse it for good.
class TeamLogRefused implements Exception {
  TeamLogRefused(this.reason);
  final String reason;

  @override
  String toString() => 'The team log does not allow this change ($reason)';
}

class LocalTeamLog {
  LocalTeamLog(this.records, this.team);
  final List<Map<String, dynamic>> records;
  final TeamState team;
}

// Only call with a signature-verified replay. A checkpoint is continuity,
// not independent authority for a server-chosen founder.
bool localTeamLogTrusted(
  LocalTeamLog? local,
  String? confirmedGenesis,
  String userId,
  String? signingPk,
  String? encryptionPk,
) {
  // The core's rule (core/src/trust.rs, R11-P2-1a).
  if (local == null || local.records.isEmpty) return false;
  return syncCore('team_log_trusted', {
        'bodies': [for (final r in local.records) r['body'] as String],
        'genesis_hash': local.team.genesisHash,
        'confirmed_genesis': confirmedGenesis,
        'user_id': userId,
        'signing_pk': signingPk,
        'encryption_pk': encryptionPk,
      })
      as bool;
}

/// Whose voucher lists count for a retired key of [signerId]: (poster, key
/// hex) pairs, the core's (core/src/trust.rs, R11-P2-1b). [trusted]:
/// localTeamLogTrusted of [team]'s log.
List<(String, String)> voucherPosters(
  String signerId,
  String? signerKey,
  String userId,
  String? signingPk,
  TeamState? team,
  bool trusted,
) => [
  for (final p
      in syncCore('key_voucher_posters', {
            'signer_id': signerId,
            'signer_key': signerKey,
            'user_id': userId,
            'signing_pk': signingPk,
            'trusted': trusted,
            ...?team?.coreArgument(),
          })
          as List)
    ((p as List)[0] as String, p[1] as String),
];

// Input must be a freshly signature-verified log, never a server key directory.
({String userId, List<(String, String)> keys}) teamFounderLineage(
  LocalTeamLog local,
) {
  final out =
      syncCore('team_log_founder_lineage', {
            'bodies': [for (final r in local.records) r['body'] as String],
          })
          as Map;
  return (
    userId: out['founder_id'] as String,
    keys: [
      for (final k in out['keys'] as List)
        ((k as List)[0] as String, k[1] as String),
    ],
  );
}

Map<String, Object?>? teamLogPin(TeamState? team) => team == null
    ? null
    : {
        'genesis_hash': team.genesisHash,
        'seq': team.headSeq,
        'hash': team.headHash,
      };

bool isTeamLogPin(Object? pin) =>
    pin is Map &&
    pin['genesis_hash'] is String &&
    pin['seq'] is int &&
    pin['hash'] is String;

/// The server's head after uploading what it lost onto its prefix of
/// [local]; [head] unchanged when it is no such prefix or refuses.
Future<Map<String, dynamic>?> _restoreTeamLog(
  Map<String, dynamic>? head,
  LocalTeamLog local,
  Map<String, dynamic>? pin,
  Future<Map<String, dynamic>?> Function(List<Map<String, dynamic>> records)
  restore,
) async {
  final localSeq = local.team.headSeq;
  final serverSeq = head == null ? -1 : head['seq'];
  if (serverSeq is! int || serverSeq >= localSeq) return head;
  final pinSeq = pin?['seq'];
  if (pinSeq is int && pinSeq > localSeq) return head;
  if (head != null &&
      (head['genesis_hash'] != local.team.genesisHash ||
          TeamLog.recordHash(local.records[serverSeq]) != head['hash'])) {
    return head;
  }
  try {
    var current = head;
    final bodies = [
      for (var seq = 0; seq < local.records.length; seq++)
        TeamLog.parseBody(local.records[seq]['body'], seq),
    ];
    // R17-L: a part ends nowhere inside a readmit (its share links).
    for (
      var start = serverSeq + 1, end = 0;
      start < local.records.length;
      start = end
    ) {
      end = TeamLog.restorePartEnd(bodies, start, teamLogPages);
      current = await restore([
        for (final r in local.records.sublist(start, end))
          {'body': r['body'], 'sig': r['sig']},
      ]);
    }
    return current;
  } catch (_) {
    return head; // refused (or 409): this pull stays a mismatch, the next compares again
  }
}

/// INV-7: this phone's cached copy of the team log ([raw], the stored records)
/// as it may be used: it replays, starts with [confirmed] (when set) and holds
/// every head in [pins]. The pins bind the log; the copy only caches it, as
/// the page keeps none and fetches it under its checkpoint pin each sign-in.
/// A copy that is missing or fails here is fetched again under the same pins
/// (SyncService.prepareInitialTeamLog), never trusted, never an end.
LocalTeamLog verifiedTeamLogCopy(
  String? raw,
  String? confirmed,
  List<Map<String, dynamic>> pins,
  Ed25519Verify verify,
) {
  if (raw == null) throw const FormatException('cached log is missing');
  final records = [
    for (final r in jsonDecode(raw) as List)
      Map<String, dynamic>.from(r as Map),
  ];
  if (records.isEmpty) throw const FormatException('cached log is empty');
  final team = TeamLog(verify).replay(records);
  requireConfirmedGenesis(confirmed, team.genesisHash);
  for (final pin in pins) {
    final seq = pin['seq'] as int;
    if (seq < 0 ||
        team.headSeq < seq ||
        team.genesisHash != pin['genesis_hash'] ||
        TeamLog.recordHash(records[seq]) != pin['hash']) {
      throw const FormatException('cached log differs from the saved head');
    }
  }
  return LocalTeamLog(records, team);
}

/// Bring [local] (this phone's copy, or null) up to [head] (the pull's
/// team_log_head). [pin] is the head an earlier pull saw. Null while the
/// organisation has no log. [fetchPage] returns the records after a seq.
Future<LocalTeamLog?> syncTeamLog({
  required TeamLog log,
  required Object? head,
  required LocalTeamLog? local,
  required Map<String, dynamic>? pin,
  String? confirmedGenesis,
  bool leftEarlierLog = false,
  String? ownUserId,
  List<String>? ownKeys,
  required Future<List<Map<String, dynamic>>> Function(int since) fetchPage,
  Future<Map<String, dynamic>?> Function(List<Map<String, dynamic>> records)?
  restore,
  TeamLogRemake? remake,
  Set<String> withdrawn = const {},
  Future<void> Function(List<String> hashes)? withdraw,
  Set<String> givenUp = const {},
}) async {
  void refuse(Object? answer) {
    final refused = (answer as Map)['refused'] as Map?;
    if (refused != null) {
      throw TeamLogMismatch(
        refused['detail'] as String,
        refused['cause'] as String,
      );
    }
  }

  // Review c02cc47 R17-R9s T4: a head of another type was "no log" here.
  final malformed = syncCore('team_log_head_check', {'head': head});
  if (malformed != null) refuse(malformed);
  var announced = head == null ? null : Map<String, dynamic>.from(head as Map);
  if (restore != null && local != null) {
    // R9-E: a server restored from a backup lost records this phone
    // accepted. It puts them back onto a prefix of its copy; any other
    // server log (fork, another genesis, a refused upload) stays a
    // mismatch below.
    announced = await _restoreTeamLog(announced, local, pin, restore);
  }
  // U7b (core/src/teamlog/follow.rs): what the core makes of the head.
  final pins = [
    if (pin != null && pin['seq'] is int)
      {
        'seq': pin['seq'],
        'hashes': [pin['hash']],
      },
  ];
  final plan =
      syncCore('team_log_follow_plan', {
            'head': announced,
            'local': local == null
                ? null
                : {
                    'seq': local.team.headSeq,
                    'hash': local.team.headHash,
                    'genesis_hash': local.team.genesisHash,
                  },
            'pins': pins,
            'pinned_genesis': pin?['genesis_hash'],
            'confirmed_genesis': confirmedGenesis,
            'left_earlier_log': leftEarlierLog,
            'who': 'this phone',
          })
          as Map;
  if (plan['check_served'] != null) {
    // Goal #440: a cause that offers to forget the pin only as far as the
    // records served bear it out, never on the unsigned head alone.
    final served = await fetchPage(-1);
    Map<String, Object?>? first;
    if (served.isNotEmpty) {
      try {
        first = {'genesis': log.replay(served.take(1).toList()).genesisHash};
      } catch (e) {
        first = {'error': '$e'};
      }
    }
    refuse(
      syncCore('team_log_follow_served', {
        'check': plan['check_served'],
        'head_shown': announced != null,
        'first': first,
      }),
    );
  }
  if (plan['none'] == true) return null;
  try {
    refuse(
      plan,
    ); // went back, or differs at a head seen: maybe a fork to follow
    if (plan['same'] == true) return local;
    return await _catchUpTeamLog(
      log,
      announced!,
      local,
      pins,
      plan['fetch'] as Map,
      fetchPage,
      withdrawn,
      refuse,
    );
  } on TeamLogMismatch catch (e) {
    if (local == null || !TeamLog.forkFollows(e.cause)) {
      rethrow;
    }
    final LocalTeamLog? followed;
    try {
      followed = await _followFork(
        log,
        announced!,
        local,
        pin,
        ownUserId,
        ownKeys,
        fetchPage,
        remake,
        withdrawn,
        withdraw,
        givenUp,
      );
    } on _ForkRefused catch (refused) {
      throw TeamLogMismatch(
        "${e.detail}; it forks from this phone's copy and is not followed: ${refused.reason}",
        e.cause,
      );
    }
    if (followed == null) rethrow;
    return followed;
  }
}

/// R13 lost grant (A; the page's TL.forkRemovals, the desktop's
/// unnamed_removal.moot and _drop_access_removed_since): what the removals
/// [served] made past the fork leave moot of [local].
class TeamLogForkRemovals {
  TeamLogForkRemovals(this.moot, this._fresh, this._removedAt, this._ownUserId);

  /// The hashes of the lost records that only gave a removed
  /// member something, the author's own step down in a hand-over to that
  /// member included: their author does not make them again.
  final Set<String> moot;
  final Set<String> _fresh;

  /// Review 1 of int10-b, B1: of a removal this copy lost and that log holds,
  /// the seq in this copy. It is not made again; what it took (given before
  /// it) is not either.
  final Map<String, int> _removedAt;
  final String? _ownUserId;

  /// Of the changes to make again, those that give a removed member nothing
  /// back; a hand-over to them goes whole.
  List<Map<String, dynamic>> remakes(List<Map<String, dynamic>> bodies) {
    var handed = false;
    final out = <Map<String, dynamic>>[];
    for (final body in bodies) {
      final data = body['data'] as Map;
      final role = body['type'] == 'member.role';
      final taken =
          (_fresh.contains(data['user_id']) ||
              (body['seq'] as int) < (_removedAt[data['user_id']] ?? 0)) &&
          (role || const {'member.add', 'access.set'}.contains(body['type']));
      if (taken && data['role'] == 'admin') handed = true;
      final ownHalf =
          handed &&
          role &&
          data['user_id'] == _ownUserId &&
          data['role'] != 'admin';
      if (!taken && !ownHalf) out.add(body);
    }
    return out;
  }
}

TeamLogForkRemovals teamLogForkRemovals(
  List<Map<String, dynamic>> local,
  List<Map<String, dynamic>> served,
  String? ownUserId,
) {
  Map<String, Map<String, dynamic>> hashed(List<Map<String, dynamic>> log) => {
    for (final (i, r) in log.indexed)
      TeamLog.recordHash(r): TeamLog.parseBody(r['body'], i),
  };
  final lost = hashed(local);
  final theirs = hashed(served);
  final both = lost.keys.toSet().intersection(theirs.keys.toSet());
  lost.removeWhere((hash, _) => both.contains(hash));
  final known = {for (final body in lost.values) TeamLog.changeKey(body)};
  final removed = <String>{}; // there, maybe let in again since
  // By a removal this copy did not lose, or of a member that log did not name.
  final fresh = <String>{};
  Map<String, dynamic>? before;
  final add = lost.isEmpty ? null : lost.values.first;
  for (final MapEntry(key: hash, value: body) in theirs.entries) {
    final userId = (body['data'] as Map)['user_id'];
    // R13 lost grant D (the desktop's first_half): right before the fork, it
    // is the first half of the lost readmit too (the same bytes).
    final firstHalf =
        hash == both.lastOrNull &&
        add?['type'] == 'member.add' &&
        (add?['data'] as Map?)?['user_id'] == userId;
    if (both.contains(hash) && !firstHalf) {
      // The pair's member.add may be the lost one itself, right before the
      // fork (the same bytes).
      before = body;
      continue;
    }
    if (body['type'] == 'member.remove') {
      final unnamed =
          before != null &&
          before['type'] == 'member.add' &&
          (before['data'] as Map)['user_id'] == userId &&
          before['author'] == body['author'];
      removed.add(userId as String);
      if (unnamed || !known.contains(TeamLog.changeKey(body)))
        fresh.add(userId);
    }
    before = body;
  }
  final removedAt = {
    for (final body in lost.values)
      if (body['type'] == 'member.remove' &&
          removed.contains((body['data'] as Map)['user_id']))
        (body['data'] as Map)['user_id'] as String: body['seq'] as int,
  };
  const given = {'member.add', 'member.role', 'member.keys', 'access.set'};
  final moot = <String>{};
  Object? handedBy;
  for (final MapEntry(key: hash, value: body) in lost.entries) {
    final data = body['data'] as Map;
    final author = body['author'];
    final gave =
        given.contains(body['type']) && removed.contains(data['user_id']);
    final stepDown =
        body['type'] == 'member.role' &&
        data['user_id'] == author &&
        author == handedBy;
    if (gave || stepDown) moot.add(hash);
    handedBy = gave && data['role'] == 'admin' ? author : null;
  }
  return TeamLogForkRemovals(moot, fresh, removedAt, ownUserId);
}

/// R13 lost grant D (the desktop's unnamed_removal.without_half_readmits):
/// [local] without the lost readmits (member.remove and member.add of one
/// member, one append) [served] holds one half of, and without what else was
/// lost about that member before them. Both changes were made anew there, and
/// they decide; the core takes a readmit whole or not at all.
List<Map<String, dynamic>> teamLogWithoutHalfReadmits(
  List<Map<String, dynamic>> local,
  List<Map<String, dynamic>> served,
) {
  final mine = {for (final r in local) TeamLog.recordHash(r)};
  final theirs = {for (final r in served) TeamLog.recordHash(r)};
  Map<String, dynamic> bodyOf(Map<String, dynamic> r) =>
      TeamLog.parseBody(r['body'], 0);
  final made = {
    for (final r in served)
      if (!mine.contains(TeamLog.recordHash(r))) TeamLog.changeKey(bodyOf(r)),
  };
  final lost = [
    for (final r in local)
      if (!theirs.contains(TeamLog.recordHash(r))) r,
  ];
  final bodies = [for (final r in lost) bodyOf(r)];
  Object? member(int i) => (bodies[i]['data'] as Map)['user_id'];
  bool isMade(int i) => made.contains(TeamLog.changeKey(bodies[i]));
  for (var i = 0; i + 1 < lost.length; i++) {
    if (bodies[i]['type'] == 'member.remove' &&
        bodies[i + 1]['type'] == 'member.add' &&
        member(i) == member(i + 1) &&
        isMade(i) != isMade(i + 1)) {
      final out = {
        for (var j = 0; j < i + 2; j++)
          if (member(j) == member(i)) TeamLog.recordHash(lost[j]),
      };
      return teamLogWithoutHalfReadmits([
        for (final r in local)
          if (!out.contains(TeamLog.recordHash(r))) r,
      ], served);
    }
  }
  return local;
}

/// I20 (the desktop's team_log_fork.passed_rotations, which says why): a fork
/// whose two sides took different identity rotations. [mine] and [there] are
/// the two logs replayed; the arguments of the core's split.
({
  Set<String> moot,
  List<Map<String, dynamic>> served,
  List<String>? held,
  Set<String> withdrawn,
})
teamLogPassedRotations(
  List<Map<String, dynamic>> local,
  List<Map<String, dynamic>> served,
  TeamState mine,
  TeamState there,
  String? ownUserId,
  List<String>? held,
  Set<String> withdrawn,
) {
  List<String>? keys(TeamState team, Object? id) => switch (team.members[id]) {
    null => null,
    final m => [m.signingPk, m.encryptionPk],
  };
  bool equal(List<String>? a, List<String>? b) =>
      a != null && b != null && a[0] == b[0] && a[1] == b[1];
  Map<String, Map<String, dynamic>> pastTheFork(
    List<Map<String, dynamic>> records,
    List<Map<String, dynamic>> others,
  ) {
    final known = {for (final r in others) TeamLog.recordHash(r)};
    return {
      for (final (i, r) in records.indexed)
        if (!known.contains(TeamLog.recordHash(r)))
          TeamLog.recordHash(r): TeamLog.parseBody(r['body'], i),
    };
  }

  Map<String, List<String>> way(
    Map<String, Map<String, dynamic>> records,
    String? id,
  ) => {
    for (final MapEntry(key: hash, value: body) in records.entries)
      if (body['type'] == 'member.keys' && body['author'] == id)
        if (body['data'] case final Map data)
          hash: [data['signing_pk'] as String, data['encryption_pk'] as String],
  };

  final lost = pastTheFork(local, served);
  final made = pastTheFork(served, local);
  final end = keys(there, ownUserId);
  final named = equal(end, keys(mine, ownUserId));
  final known =
      named ||
      equal(end, held) ||
      way(lost, ownUserId).values.any((step) => equal(step, end));
  final own = known ? [...way(made, ownUserId).keys] : <String>[];
  final moot = <String>{};
  for (final id in there.members.keys) {
    final steps = [...way(lost, id).keys];
    final goneThrough = [
      keys(there, id),
      ...way(made, id).values,
    ].any((step) => equal(step, keys(mine, id)));
    if (goneThrough) {
      moot.addAll(steps);
    } else if (id == ownUserId) {
      moot.addAll(steps.reversed.skip(1));
    }
  }
  final again =
      named ||
      made.entries.every(
        (e) => e.value['author'] != ownUserId || withdrawn.contains(e.key),
      );
  final passed = own.reversed.skip(1).toSet();
  return (
    moot: moot,
    served: [
      for (final r in served)
        if (!passed.contains(TeamLog.recordHash(r))) r,
    ],
    held: named && own.isNotEmpty ? end : held,
    withdrawn: again ? withdrawn.difference(own.toSet()) : withdrawn,
  );
}

/// Goal #442 (bg344 random run of TeamLogMachine): the server lost its log
/// and one device of this account put back a shorter copy, so it forks from
/// what this phone holds. Review 18c300f R16-H1: the server keeps what a
/// device of this account withdrew (a hand-over the server refused, a
/// dropped rotation), so a fork is followed only as far as
/// the core allows (U7d); a member's phone follows once every change
/// it saw is on the server's side (on 18c300f: 'does not replay' for good).
/// Null: the mismatch stands; [_ForkRefused]: it stands, and why.
Future<LocalTeamLog?> _followFork(
  TeamLog log,
  Map<String, dynamic> head,
  LocalTeamLog local,
  Map<String, dynamic>? pin,
  String? ownUserId,
  List<String>? ownKeys,
  Future<List<Map<String, dynamic>>> Function(int since) fetchPage,
  TeamLogRemake? remake,
  Set<String> withdrawn,
  Future<void> Function(List<String> hashes)? withdraw,
  Set<String> givenUp,
) async {
  final headSeq = head['seq'];
  if (headSeq is! int || headSeq < 0) return null;
  final served = <Map<String, dynamic>>[];
  for (var page = 0; page < teamLogPages && served.length <= headSeq; page++) {
    final got = (await fetchPage(
      served.length - 1,
    )).take(headSeq + 1 - served.length).toList();
    if (got.isEmpty) break;
    served.addAll(got);
  }
  final TeamState team;
  try {
    team = log.replay(served);
  } catch (_) {
    return null;
  }
  // U7d: where it forks, whether it is followed and what is made again are
  // the core's (core/src/teamlog/fork_follow.rs). [withdrawn]: what this
  // phone sent and the server refused, and this account's records a fork
  // it followed went on without.
  final pins = [
    if (pin != null && pin['seq'] is int)
      {
        'seq': pin['seq'],
        'hashes': [pin['hash']],
      },
  ];
  final passed = teamLogPassedRotations(
    local.records,
    served,
    local.team,
    team,
    ownUserId,
    ownKeys,
    withdrawn,
  );
  final settled = {..._settledThere(local, served, team), ...passed.moot};
  (TeamLogForkRemovals, Map) splitOf(
    List<Map<String, dynamic>> copy,
    List<Map<String, dynamic>> pins,
  ) {
    final TeamLogForkRemovals removals;
    try {
      removals = teamLogForkRemovals(copy, served, ownUserId);
    } on TeamLogError catch (e) {
      throw _ForkRefused('$e'); // a served record that is none
    }
    return (
      removals,
      TeamLog.forkSplit(
        copy,
        passed.served,
        pins,
        ownUserId,
        passed.held,
        passed.withdrawn,
        givenUp: {...givenUp, ...removals.moot, ...settled},
      ),
    );
  }

  var (removals, split) = splitOf(local.records, pins);
  // core/src/teamlog/fork.rs; it read the pins first: this copy holds them.
  if ('${split['refusal']}'.contains('it holds one half of the readmit')) {
    final left = teamLogWithoutHalfReadmits(local.records, served);
    (removals, split) = splitOf(left, []);
    // The served log starts with what is left: nothing else was lost.
    if (split['stand'] == true) split = {'fork': left.length, 'missing': []};
  }
  final refusal = split['refusal'] as String?;
  if (refusal != null && refusal.contains(forkAuthorRemakes)) {
    // Review 2 of d14-tl: the author may never make it again; the user's way
    // out, as the desktop's 'sezam team-log follow-server'.
    final plan = teamLogFollowServerPlan(log, local.records, served, ownUserId);
    final admins = [
      for (final (id, fingerprint) in plan.admins) '$id ($fingerprint)',
    ].join(', ');
    throw _ForkRefused(
      '$refusal; if its author gave that change up (handed the admin role '
      'away for good, or discarded it): ask the author whether they gave '
      "that change up; compare the fingerprint of the admin at the server's "
      "head, ${admins.isEmpty ? 'none' : admins}, with the one that admin's "
      "own device shows (its key fingerprint, not the author's once the role "
      "stayed with another member); then 'Nasledovať denník servera' in "
      'Settings',
    );
  }
  if (refusal != null) throw _ForkRefused(refusal);
  if (split['stand'] == true) return null;
  final fork = split['fork'] as int;
  // This phone keeps no unpushed identity rotation: a lost one is not
  // linked again.
  final take = TeamLog.forkTake(
    team,
    head,
    local.records.sublist(fork),
    split['missing'] as List,
    ownUserId,
    ownKeys,
    null,
  );
  if (take['stand'] == true) return null;
  final plan = take['follow'] as Map;
  // Capability finding 505 (desktop: _follow_fork): this account's records
  // left behind are withdrawn - a server serving them again later is not
  // followed (their changes went out again, or aside).
  final abandoned = List<String>.from(plan['abandoned'] as List);
  Future<LocalTeamLog> follow(LocalTeamLog followed) async {
    if (abandoned.isNotEmpty) {
      if (withdraw == null)
        throw StateError(
          'a phone following a fork withdraws what it left behind',
        );
      await withdraw(abandoned);
    }
    return followed;
  }

  final bodies = removals.remakes([
    for (final body in plan['remake'] as List)
      Map<String, dynamic>.from(body as Map),
  ]);
  if (bodies.isEmpty) return follow(LocalTeamLog(served, team));
  if (ownUserId == null || remake == null) return null;
  // Review 18c300f R16-M5 (desktop: _follow_fork queues them again): this
  // account's lost changes go out again on the server's head; the phone made
  // them, or nobody else holds them, and on 18c300f it waited for good.
  // H1 (desktop: _drop_rekeys_the_server_lost): a re-key whose new key a
  // restored server holds no copy of is not named again: no device could
  // write in the folder. The removal made again leaves it waiting for a
  // re-key, which a desktop's next push makes.
  final lostKeys = await remake.lostKeys([
    for (final body in bodies)
      if (body['type'] == 'folder.key' &&
          (body['data'] as Map)['prev_dek_id'] != null)
        (body['data'] as Map)['dek_id'] as String,
  ]);
  var after = team;
  final records = <Map<String, dynamic>>[];
  String? setAside;
  try {
    for (final body in bodies) {
      if (lostKeys.contains((body['data'] as Map)['dek_id'])) continue;
      final data = TeamLog.resolveChange(
        after,
        body['type'] as String,
        Map<String, dynamic>.from(body['data'] as Map),
      );
      if (data == null) continue;
      final record = remake.sign(
        TeamLog.nextBody(after, body['type'] as String, ownUserId, data),
      );
      after = log.replay([record], after);
      records.add(record);
    }
  } on TeamLogError catch (e) {
    // As the desktop's queue: made together, set aside together.
    setAside = '$e';
  }
  if (setAside == null && records.isNotEmpty) {
    switch (await remake.append(records)) {
      case RemakeOutcome.taken:
        return follow(LocalTeamLog([...served, ...records], after));
      case RemakeOutcome.moved:
        return null; // another device appended meanwhile: the next pull compares again
      case RemakeOutcome.refused:
        setAside = 'the server refused them';
    }
  }
  if (setAside != null) await remake.setAside(bodies, setAside);
  return follow(LocalTeamLog(served, team));
}

/// What became of the records a phone made again (R16-M5).
enum RemakeOutcome { taken, moved, refused }

/// How a phone makes this account's lost team changes again (R16-M5):
/// [lostKeys] names those of the given keys the server holds no copy of,
/// [sign] signs a body with the account's key, [append] posts the records
/// onto the server's head, [setAside] reports the changes the log or the
/// server no longer takes (the desktop's 'sezam team-log queue').
class TeamLogRemake {
  TeamLogRemake({
    required this.lostKeys,
    required this.sign,
    required this.append,
    required this.setAside,
  });
  final Future<Set<String>> Function(List<String> keyIds) lostKeys;
  final Map<String, dynamic> Function(Map<String, Object?> body) sign;
  final Future<RemakeOutcome> Function(List<Map<String, dynamic>> records)
  append;
  final Future<void> Function(List<Map<String, dynamic>> changes, String reason)
  setAside;
}

class _ForkRefused implements Exception {
  _ForkRefused(this.reason);
  final String reason;
}

Future<LocalTeamLog> _catchUpTeamLog(
  TeamLog log,
  Map<String, dynamic> head,
  LocalTeamLog? local,
  List<Map<String, Object?>> pins,
  Map fetch,
  Future<List<Map<String, dynamic>>> Function(int since) fetchPage,
  Set<String> withdrawn,
  void Function(Object? answer) refuse,
) async {
  final upto = fetch['upto'] as int;
  var team = local?.team ?? TeamState();
  final records = [...?local?.records];
  final fetched = <String>[];
  String? error;
  for (var page = 0; page < teamLogPages && team.headSeq < upto; page++) {
    final got = await fetchPage(team.headSeq);
    if (got.isEmpty) break;
    // Appended after this pull's head: the next pull takes it.
    final batch = got.take(upto - team.headSeq).toList();
    try {
      team = log.replay(batch, team); // prev of the first = this phone's head
    } catch (e) {
      error = '$e';
      break;
    }
    records.addAll(batch);
    fetched.addAll(batch.map(TeamLog.recordHash));
  }
  final reached = team.headSeq >= 0;
  refuse(
    syncCore('team_log_follow_caught_up', {
      'head': head,
      'since': fetch['since'],
      'pins': pins,
      'fetched': fetched,
      'replay_error': error,
      'state': {
        'seq': team.headSeq,
        'hash': reached ? team.headHash : null,
        'genesis_hash': reached ? team.genesisHash : null,
      },
      'withdrawn': [...withdrawn],
      'admin_refusal': reached ? TeamLog.adminPolicyRefusal(team) : null,
      'who': 'this phone',
    }),
  );
  return LocalTeamLog(records, team);
}

/// Ids among [pulled] (folders and items) the log refuses: judged in the
/// rows after the pull, a removal or move against what this device held
/// ([held]). A refused change is not applied; the copy held stays.
/// [reasons], when given, gets why each refused folder/item was refused.
///
/// web-p7 review 3 B4: judged in the tree of the copies taken, as the web's
/// pull. The rows after the pull held the refused copies too: Carol's x
/// under Ops's key below her forged move of Sub into Ops was judged in Ops
/// (where she writes) once this phone held no live x to move it from (its
/// delete queued), and was held aside as a conflict 'Use the server's
/// version' could take. Now a refused copy is replaced by the copy held (or
/// left out) and the rest judged again in that tree, the topmost refusal
/// first: what is below a folder this phone held may be refused only for
/// the tree that folder's refused copy put it in (an honest edit below the
/// forged move is taken); below one it never held, it stays refused with it.
Set<String> teamLogRefusedPulls(
  List<Map<String, dynamic>> pulled,
  Map<String, Map<String, dynamic>> held,
  TeamState team,
  String? ownUserId, {
  String? ownEncryptionPk,
  Map<String, String>? reasons,
}) {
  final judgedAll = [
    for (final row in pulled)
      if (row['object_type'] == 'node' || row['object_type'] == 'entry') row,
  ];
  final refused = <String>{};
  // Until no fresh refusal is left (review 4 B1): each pass refuses at least
  // one row not refused before, so this ends within one pass per judged row.
  // Cut off after 64 passes the rest was taken: a forged chain of 64 refused
  // folders applied Sub below it (x vanished, a new item in Sub was dropped).
  for (var pass = 0; pass <= judgedAll.length; pass++) {
    final after = {
      ...held,
      for (final row in pulled)
        if (!refused.contains(row['id'])) row['id'] as String: row,
    };
    final judged = [
      for (final row in judgedAll)
        if (!refused.contains(row['id'])) row,
    ];
    final verdicts = teamLogVerdicts(
      judged,
      held,
      team,
      ownUserId: ownUserId,
      sealing: false,
      after: after,
    );
    final fresh = <String, String>{
      for (var i = 0; i < judged.length; i++)
        if (verdicts[i].refusal != null)
          judged[i]['id'] as String: verdicts[i].refusal!,
    };
    if (fresh.isEmpty) break;
    final replaced = {
      for (final id in fresh.keys)
        if (held.containsKey(id)) id,
    };
    bool below(String id) {
      final seen = <String>{};
      var cur = after[id]?['parent_ref'] as String?;
      while (cur != null && seen.add(cur) && seen.length < 64) {
        if (replaced.contains(cur)) return true;
        cur = after[cur]?['parent_ref'] as String?;
      }
      return false;
    }

    final top = [
      for (final id in fresh.keys)
        if (!below(id)) id,
    ];
    for (final id in top.isEmpty ? fresh.keys : top) {
      _noted(reasons, id, fresh[id]);
      refused.add(id);
    }
  }
  return {
    for (final row in pulled)
      if (row['object_type'] == 'envelope' &&
          row['is_deleted'] != 1 &&
          team.dekIndex.containsKey(row['parent_ref']) &&
          !TeamLog.envelopeValid(
            team,
            row['signer_id'] as String? ?? '',
            row['target_user_id'] as String? ?? '',
            row['parent_ref'] as String,
            row['access_level'] as String?,
            row['target_user_id'] == ownUserId && ownEncryptionPk != null
                ? ownEncryptionPk
                : team.members[row['target_user_id']]?.encryptionPk ?? '',
          ))
        row['id'] as String,
    ...refused,
  };
}

String? _noted(Map<String, String>? reasons, String id, String? refusal) {
  if (refusal != null) reasons?[id] = refusal;
  return refusal;
}

/// The log's refusal of a write whose signer has no write access there.
const teamLogNoWriteAccess = 'team log gives no write access here';

/// R19 #523 (capability run 823), as the desktop's UNKNOWN_KEY (R16-Z
/// SM26a): a write sealed with a key a server that lost the log's records
/// does not name yet. Dropped, a delta pull never sent it again once the
/// records were put back, and the phone lost the folder's content.
const teamLogUnknownKey = 'sealed with a key the team log does not know';

/// Setting: pulled writes refused with [teamLogNoWriteAccess] or
/// [teamLogUnknownKey] (id -> the object as served), judged again once the
/// log gives their author write or names their key.
const teamLogNoWriteAccessSetting = 'team_log_writes_without_access';

/// Review 8595ec1 (R10-C): pulled folders/items the log refused only for
/// want of write access, kept as the server sent them ([refused]: id ->
/// object), that the log now lets their author write in the team folder
/// above them ([rows]: this phone's objects). Founding the log hid such
/// older items; given write access, they come back without a full resync.
List<Map<String, dynamic>> writesTheLogNowAllows(
  Map<String, dynamic> refused,
  Map<String, Map<String, dynamic>> rows,
  TeamState team,
) => [
  for (final obj in refused.values.whereType<Map>())
    if (_nowWritable(Map<String, dynamic>.from(obj), rows, team) ||
        _keyNowKnown(Map<String, dynamic>.from(obj), team))
      Map<String, dynamic>.from(obj),
];

bool _keyNowKnown(Map<String, dynamic> obj, TeamState team) {
  final payload = obj['payload'];
  if (payload is! String) return false;
  final Uint8List bytes;
  try {
    bytes = base64Decode(payload);
  } on FormatException {
    return false;
  }
  final dekId = sealingDekId({
    'object_type': obj['object_type'],
    'payload': bytes,
  });
  return dekId != null && team.dekIndex.containsKey(dekId);
}

bool _nowWritable(
  Map<String, dynamic> obj,
  Map<String, Map<String, dynamic>> rows,
  TeamState team,
) {
  final id = obj['id'] as String?;
  final folder = id != null && TeamLog.isTeamFolder(team, id)
      ? id
      : teamFolderAbove(rows, team, obj['parent_ref'] as String?);
  final author =
      obj['signature_user_id'] as String? ?? obj['owner_id'] as String?;
  return folder != null &&
      author != null &&
      TeamLog.mayWrite(team, folder, author);
}

/// A write's source, destination and keys can all depend on the log, even
/// when a tier-2 key itself is private or a move leaves the team folder.
void requireTrustedTeamWrites(
  LocalTeamLog? local,
  String? confirmedGenesis,
  String userId,
  String? signingPk,
  String? encryptionPk,
  List<Map<String, dynamic>> writes,
  Map<String, Map<String, dynamic>> held,
) {
  requireConfirmedGenesis(confirmedGenesis, local?.team.genesisHash);
  if (local == null ||
      localTeamLogTrusted(
        local,
        confirmedGenesis,
        userId,
        signingPk,
        encryptionPk,
      ))
    return;
  final team = local.team;
  final after = {...held, for (final row in writes) row['id'] as String: row};
  bool touches(
    Map<String, dynamic> row,
    Map<String, Map<String, dynamic>> rows,
  ) =>
      TeamLog.isTeamFolder(team, row['id'] as String) ||
      teamFolderAbove(rows, team, row['parent_ref'] as String?) != null ||
      team.dekIndex.containsKey(row['id']) ||
      team.dekIndex.containsKey(row['parent_ref']) ||
      team.dekIndex.containsKey(sealingDekId(row));
  for (final row in writes) {
    final previous = held[row['id']];
    if (touches(row, after) || (previous != null && touches(previous, held))) {
      throw TeamLogRefused('the founder is not confirmed on this device');
    }
  }
}

/// Why the folder/item [row] this account is about to write may not leave
/// this device, or null (the server's push rule, sealing=true). [rows] is
/// the local state; [row] replaces its copy there.
String? teamLogWriteRefusal(
  TeamState team,
  String userId,
  Map<String, dynamic> row,
  Map<String, Map<String, dynamic>> rows,
) {
  return teamLogVerdicts(
    [row],
    rows,
    team,
    ownUserId: userId,
    sealing: true,
  ).single.refusal;
}
