// The phone as a device of the state machine (review 10 section 6 and
// section 7 point 4): the unmodified app services, driven one command at a
// time by tests/phone_device.py. The Python side writes `cmd<N>.json` into
// SEZAM_X3_DIR; this answers with `res<N>.json`: {"error": ..., "view": ...}.
// Without SEZAM_X3_* it is skipped.
//
// The view lists what the phone shows (folders and entries with their names
// and parents, the root left out) and what it still has to send.

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:biometric_storage/biometric_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/models/vault_models.dart';
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/unsent_changes.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

/// The phone's fingerprint sensor: the right finger, every time.
class _Fingerprint extends MethodChannelBiometricStorage {
  final _held = <String, String>{};

  @override
  Future<CanAuthenticateResponse> canAuthenticate() async =>
      CanAuthenticateResponse.success;

  @override
  Future<BiometricStorageFile> getStorage(
    String name, {
    StorageFileInitOptions? options,
    bool forceInit = false,
    PromptInfo promptInfo = PromptInfo.defaultValues,
  }) async => BiometricStorageFile(this, name, promptInfo);

  @override
  Future<String?> read(String name, PromptInfo promptInfo) async => _held[name];

  @override
  Future<void> write(
    String name,
    String content,
    PromptInfo promptInfo,
  ) async => _held[name] = content;

  @override
  Future<bool?> delete(String name, PromptInfo promptInfo) async =>
      _held.remove(name) != null;
}

void main() {
  final serverUrl = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];

  test(
    'the phone takes commands',
    () async {
      await setUpPhone('$dir/app');
      BiometricStorage.instance = _Fingerprint();
      final net = Net();
      await http.runWithClient(() async {
        final auth = AuthService();
        final sync = SyncService();
        final vault = VaultService();
        initPhoneCrypto();
        await vault.init();
        var unlocked = false;
        // The conflicts the last command resolved (the Sync's dialog).
        final resolved = <String>[];
        // web-p7 review 2 B1: what the last pull gave the conflict dialog.
        var pulledConflicts = <String>[];
        // What it says besides: two versions of one number; no pull came.
        var equivocations = <String>[];
        var notConfirmed = false;
        Map<String, Object>?
        told; // what the password dialog tells after the change

        Future<Map<String, dynamic>> view() async {
          if (!unlocked) {
            // R13 i17: what a refused sign-in left open, as the app has it.
            return {
              'unlocked': false,
              'open': vault.isUnlocked,
              'session': sync.isAuthenticated,
            };
          }
          final root = vault.rootNodeId;
          String parent(String? p) => p == null || p == root ? 'ROOT' : p;
          return {
            'unlocked': true,
            'root': root,
            'nodes': [
              for (final n in vault.allNodes)
                if (n.id != root)
                  {'id': n.id, 'name': n.name, 'parent': parent(n.parentRef)},
            ],
            // The folder bar (vault_screen.dart).
            'top': [for (final n in vault.listNodes(root)) n.id],
            // SPEC G4: those shown as "does not open", the root as ROOT.
            'closed': [
              for (final n in vault.allNodes)
                if (vault.doesNotOpen(n.id)) n.id == root ? 'ROOT' : n.id,
            ],
            'entries': [
              for (final e in vault.allEntries)
                {
                  'id': e.id,
                  'name': e.name,
                  'parent': parent(e.parentRef),
                  'value': e.fields.isEmpty ? null : e.fields.first.value,
                },
            ],
            'dirty': [
              for (final o in await DatabaseService().getDirtyObjects())
                o['id'],
            ],
            'conflicts': [
              for (final c in await DatabaseService().getSyncConflicts())
                c['object_id'],
            ],
            // Which copy each question is about.
            'asked_about': {
              for (final c in await DatabaseService().getSyncConflicts())
                c['object_id'] as String: [
                  c['server_version'],
                  c['server_payload_hash'],
                ],
            },
            'session': sync.isAuthenticated,
            // R12-N1: kept, though a list from 0 left them out.
            'not_served': jsonDecode(
              await DatabaseService().getSetting(notServedSetting) ?? '[]',
            ),
          };
        }

        Future<void> restart() async {
          sync.forgetRunningSyncsForTesting();
          sync.clearToken();
          vault.lock();
          unlocked = false;
          await DatabaseService().close();
          await vault.init();
        }

        Future<String?> run(Map<String, dynamic> cmd) async {
          final root = vault.rootNodeId;
          String parentOf(Object? p) =>
              p == null || p == 'ROOT' ? root! : p as String;
          // As the edit dialog sends them (entry_detail_screen.dart).
          List<EntryField> fields() => [
            for (final f in cmd['fields'] as List? ?? const [])
              EntryField.fromJson(f as Map<String, dynamic>),
            if (cmd['fields'] == null)
              EntryField(
                key: 'password',
                value: cmd['value'] as String,
                sensitive: true,
              ),
          ];
          switch (cmd['action']) {
            case 'connect':
              final c = await auth.connectToServer(
                serverUrl: serverUrl!,
                password: cmd['password'] as String,
                username: cmd['username'] as String,
              );
              unlocked = c.outcome == ConnectOutcome.connected;
              return unlocked ? null : 'connect: ${c.outcome} ${c.message}';
            // A new vault on this phone, registered with an invitation
            // (server_connect_screen.dart); then, once the admin approved
            // it, what its approval poll does.
            case 'register':
              await auth.createNewVault(password: cmd['password'] as String);
              final r = await auth.registerWithInvitation(
                serverUrl: serverUrl!,
                username: cmd['username'] as String,
                password: cmd['password'] as String,
                invitationToken: cmd['invitation'] as String,
              );
              unlocked = vault.isUnlocked;
              return r.outcome == ConnectOutcome.needsApproval
                  ? null
                  : 'register: ${r.outcome} ${r.message}';
            case 'approved':
              if (!await auth.pollForApproval(
                username: cmd['username'] as String,
                password: cmd['password'] as String,
                serverUrl: serverUrl!,
              )) {
                return 'not approved';
              }
              await sync.pull();
              await vault.reloadData();
              return null;
            // The server lost the account: the Sync button's way back
            // (vault_screen.dart).
            case 'rejoin':
              final back = await auth.rejoinServer(
                password: cmd['password'] as String,
              );
              await vault.reloadData();
              return back.success ? null : 'rejoin: ${back.error}';
            case 'unlock':
              var r = await auth.unlockWithPassword(
                password: cmd['password'] as String,
                username: cmd['username'] as String,
                serverUrl: serverUrl!,
              );
              // The lock screen's 'Previous password' prompt
              // (unlock_screen.dart): the password changed on another device.
              final previous = cmd['previous'] as String?;
              if (r.needsPreviousPassword && previous != null) {
                r = await auth.unlockWithPassword(
                  password: cmd['password'] as String,
                  username: cmd['username'] as String,
                  serverUrl: serverUrl,
                  previousPassword: previous,
                );
              }
              unlocked = r.success;
              return r.success ? null : 'unlock: ${r.error}';
            case 'unlock_offline':
              final r = await auth.unlockOffline(
                password: cmd['password'] as String,
              );
              unlocked = r.success;
              return r.success ? null : 'unlock: ${r.error}';
            // Settings: Biometric Unlock, then the lock screen's finger.
            case 'enable_fingerprint':
              await auth.enableBiometrics(vault.currentKek!);
              return null;
            case 'unlock_fingerprint':
              final r = await auth.unlockWithBiometrics();
              unlocked = r.success;
              return r.success ? null : 'unlock: ${r.error}';
            // The system ended the app; the person starts it again.
            case 'restart':
              await restart();
              return null;
            // Settings: Zmeniť heslo účtu (password_change_dialog.dart).
            case 'change_password':
              // dynamic: this file also runs on the code before the change.
              final dynamic r = await (auth as dynamic).changePassword(
                currentPassword: cmd['password'] as String,
                newPassword: cmd['new_password'] as String,
              );
              unlocked = vault.isUnlocked;
              if (r.success as bool) {
                told = {
                  'unopened': r.unopenedKeys as int,
                  'print_shares': r.printShares as bool,
                };
              }
              return r.error as String?;
            // The dialog a sync opens after a change made on another device.
            case 'adopt':
              final r = await auth.adoptPasswordChangedElsewhere(
                currentPassword: cmd['password'] as String,
              );
              unlocked = vault.isUnlocked;
              return r.error;
            case 'lock':
              await auth.lock();
              unlocked = false;
              return null;
            case 'create_folder':
              await vault.createNode(
                name: cmd['name'] as String,
                parentRef: parentOf(cmd['parent']),
              );
              return null;
            case 'create_personal':
              await vault.createPersonalFolder(name: cmd['name'] as String);
              return null;
            case 'create_entry':
              await vault.createEntry(
                parentRef: parentOf(cmd['parent']),
                name: cmd['name'] as String,
                fields: fields(),
              );
              return null;
            case 'edit_entry':
              await vault.updateEntry(
                entryId: cmd['id'] as String,
                name: cmd['name'] as String,
                fields: fields(),
              );
              return null;
            case 'delete_entry':
              await vault.deleteEntry(cmd['id'] as String);
              return null;
            case 'delete_folder':
              await vault.deleteNode(cmd['id'] as String);
              return null;
            // Like the app (vault_screen.dart): no session, no sync.
            case 'pull' || 'push' || 'sync' || 'full_resync'
                when !sync.isAuthenticated:
              return 'offline';
            // The app's Sync button (vault_screen.dart): push, pull, then the
            // conflict dialog's choice for every conflict held.
            case 'sync':
              final cycle = await sync.sync();
              pulledConflicts = [for (final c in cycle.pull.conflicts) c.id];
              final useServer = cmd['keep'] != 'mine';
              final held = await DatabaseService().getSyncConflicts();
              var unresolved = 0;
              for (final c in held) {
                final id = c['object_id'] as String;
                final ok = useServer
                    ? await vault.takeServerVersion(id)
                    : await vault.keepLocalChange(
                        id,
                        c['server_version'] as int,
                      );
                if (ok) resolved.add(id);
                if (!ok) unresolved++;
              }
              if (!useServer && held.isNotEmpty) await sync.push();
              await vault.reloadData();
              if (unresolved > 0) {
                return 'refused: $unresolved conflict(s) not resolved';
              }
              return cycle.push.errors.isEmpty
                  ? null
                  : 'push: ${cycle.push.errors.join('; ')}';
            // web-p7 review 3 B1: the dialog's 'Keep my changes' of one
            // conflict, with the server version the dialog was given.
            case 'keep':
              final kept = await vault.keepLocalChange(
                cmd['id'] as String,
                cmd['server_version'] as int,
              );
              await vault.reloadData();
              return kept ? null : 'not kept';
            // web-p7 review 7 B1: its 'Use server versions' of one conflict.
            case 'use_server':
              final taken = await vault.takeServerVersion(cmd['id'] as String);
              await vault.reloadData();
              return taken ? null : 'not resolved';
            case 'pull':
              final pulled = await sync.pull();
              pulledConflicts = [for (final c in pulled.conflicts) c.id];
              equivocations = pulled.equivocations;
              await vault.reloadData();
              return null;
            // The Sync button's key-change dialog, answered "accept" (the user
            // checked the member's new fingerprint with them).
            case 'accept_key_change':
              try {
                await sync.pull();
              } on TofuKeyChangeException catch (change) {
                await sync.acceptTofuKeyChange(change, change.newFingerprint);
                return null;
              }
              return 'no key change to accept';
            case 'push':
              final dynamic pushed = await sync.push();
              // dynamic: this file also runs on the code before package 3.2,
              // whose push ends without a pull.
              try {
                notConfirmed = pushed.notConfirmed != null;
                pulledConflicts = [
                  for (final c in pushed.pulled?.conflicts ?? const []) c.id,
                ];
                equivocations = [...?pushed.pulled?.equivocations];
              } on NoSuchMethodError {
                notConfirmed = false;
              }
              await vault.reloadData();
              return pushed.errors.isEmpty
                  ? null
                  : 'push: ${pushed.errors.join('; ')}';
            // The 'Full resync required' dialog's Export & full resync.
            case 'full_resync':
              await sync.fullResync(confirmed: true);
              await vault.reloadData();
              return null;
            // Settings: Import unsent changes, with the file it wrote last.
            case 'import_unsent':
              final file = await sync.latestUnsentExport();
              final bytes = await file!.readAsBytes();
              final r = await vault.reapplyUnsentChanges(
                parseUnsentExport(bytes),
                keys: parseUnsentExportKeys(bytes),
                accountKeyRing: await sync.ownSigningKeyRing(),
              );
              return r.notApplied.isEmpty ? null : r.notApplied.join('; ');
            case 'view':
              return null;
          }
          return 'unknown action ${cmd['action']}';
        }

        for (var n = 0; ; n++) {
          final file = File('$dir/cmd$n.json');
          final deadline = DateTime.now().add(const Duration(minutes: 20));
          while (!file.existsSync()) {
            if (DateTime.now().isAfter(deadline)) fail('no command $n');
            await Future<void>.delayed(const Duration(milliseconds: 50));
          }
          final cmd =
              jsonDecode(file.readAsStringSync()) as Map<String, dynamic>;
          if (cmd['action'] == 'quit') break;
          String? error;
          resolved.clear();
          pulledConflicts = [];
          equivocations = [];
          notConfirmed = false;
          told = null;
          // What fails during this command: {"down": [path], "drop": path (a
          // POST's answer), "refuse": {path, method, status, body}, "lock_at":
          // path (the vault locks itself as it is sent), "kill": {at, n}}.
          final fault = cmd['fault'] as Map<String, dynamic>? ?? const {};
          net.downPaths.addAll([
            for (final path in fault['down'] as List? ?? const [])
              path as String,
          ]);
          net.dropResponsePath = fault['drop'] as String?;
          final refuse = fault['refuse'] as Map<String, dynamic>?;
          if (refuse != null) {
            net.refusePath = refuse['path'] as String;
            net.refuseMethod = refuse['method'] as String?;
            net.refuseStatus = refuse['status'] as int;
            net.refuseBody = jsonEncode(refuse['body'] ?? {'detail': 'no'});
          }
          final patch = fault['patch'] as Map<String, dynamic>?;
          net.patchGet = patch == null
              ? null
              : (
                  path: patch['path'] as String,
                  fields: patch['fields'] as Map<String, dynamic>,
                );
          net.onSend = fault['lock_at'] == null
              ? null
              : (path) => path == fault['lock_at'] ? vault.lock() : null;
          // The user types on in this item at every synchronisation request.
          if (fault['type_on'] case final String id) {
            var more = 0;
            net.onSend = (path) => path == '/api/sync'
                ? unawaited(vault.updateEntry(entryId: id, name: 'x${more++}'))
                : null;
          }
          final kill = fault['kill'] as Map<String, dynamic>?;
          appKill = kill == null
              ? null
              : AppKill(kill['at'] as String, kill['n'] as int);
          try {
            error = await (appKill == null
                ? run(cmd)
                : Future.any([
                    run(cmd),
                    appKill!.done.future.then((_) => 'killed'),
                  ]));
            if (appKill?.done.isCompleted ?? false) {
              appKill = null;
              await restart();
            }
            await net.settle();
          } on Error catch (e, stack) {
            // A programming error is the phone's bug, not a refusal.
            error = 'threw: $e\n$stack';
          } on Object catch (e) {
            error = 'refused: ${e.runtimeType}: $e';
          }
          net.downPaths.clear();
          net.onSend = null;
          net.dropResponsePath = net.refusePath = net.refuseMethod = null;
          appKill = null;
          final out = jsonEncode({
            'error': error,
            'view': await view(),
            'resolved': resolved,
            'pulled_conflicts': pulledConflicts,
            'equivocations': equivocations,
            'not_confirmed': notConfirmed,
            // Since the last answer, those of a sync in the background too.
            'pushed': [
              for (final body in net.pushed)
                (jsonDecode(body) as Map)['objects'],
            ],
            'told': told,
            'from_zero': net.fromZero,
          });
          net.pushed.clear();
          File('$dir/res$n.json.tmp').writeAsStringSync(out);
          File('$dir/res$n.json.tmp').renameSync('$dir/res$n.json');
        }
        if (unlocked) await auth.lock();
        await net.settle();
      }, () => net);
    },
    skip: serverUrl == null || dir == null
        ? 'run by tests/phone_device.py'
        : false,
    timeout: const Timeout(Duration(hours: 2)),
  );
}
