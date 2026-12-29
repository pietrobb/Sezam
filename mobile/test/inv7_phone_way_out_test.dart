// INV-7 against a real server (tests/test_inv7_phone_way_out.py): a team log
// this phone refuses never keeps the vault locked, and each cause has a way
// out that runs on the unlocked vault. A damaged cached copy is fetched again
// by the next sync, held to its pins, and what was written meanwhile goes out;
// account keys naming another log are forgotten together with the own pin.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:sezam_mobile/services/auth_service.dart';
import 'package:sezam_mobile/services/crypto_service.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';
import 'package:sezam_mobile/services/team_log_client.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/real_server_phone.dart';

void main() {
  final server = env['SEZAM_X3_SERVER'];
  final dir = env['SEZAM_X3_DIR'];
  test(
    'a phone refusing its team log unlocks and finds the way out',
    () async {
      final cfg =
          jsonDecode(File('$dir/config.json').readAsStringSync())
              as Map<String, dynamic>;
      final uid = cfg['user_id'] as String;
      final password = cfg['password'] as String;
      final genesis = cfg['genesis'] as String;
      final other = 'ab' * 32;
      await setUpPhone('$dir/app');
      final net = Net();
      await http.runWithClient(() async {
        final auth = AuthService();
        final sync = SyncService();
        final vault = VaultService();
        final db = DatabaseService();
        initPhoneCrypto();
        await vault.init();
        final unlocked = await auth.unlockWithPassword(
          serverUrl: server!,
          username: cfg['username'] as String,
          password: password,
        );
        expect(unlocked.success, isTrue, reason: unlocked.error);
        await net.settle();
        await sync.sync();
        expect(vault.teamLog?.team.genesisHash, genesis);
        final personal = await vault.createPersonalFolder(name: 'mine');
        await sync.sync();
        expect(await sync.getDirtyObjectCount(), 0);

        Future<void> relock() async {
          await auth.lock();
          await net.settle();
          await DatabaseService().close();
        }

        // 1. A damaged cached copy: offline the vault opens, the team is refused.
        await relock();
        await db.setSetting(teamLogRecordsSetting, '{');
        final damaged = await auth.unlockOffline(password: password);
        expect(damaged.success, isTrue, reason: damaged.error);
        expect(vault.teamLogRefusal?.cause, 'local_damaged');
        // Not the admin's Ops, whose key opens without the log.
        expect(vault.allNodes.map((n) => n.name), ['mine']);
        // INV-7: the copy failing to come (here 503, all three fetches of the
        // background sync the write starts: before the push, at its end, and
        // the sync's own) never holds the personal change back. Before: the
        // sync threw at the fetch before its push, so nothing went out on any
        // sync while the server did not serve the log.
        var refusals = 3;
        net.pushed.clear();
        net.refuseStatus = 503;
        net.onSend = (path) {
          if (path == '/api/team-log' && refusals-- > 0) net.refusePath = path;
        };
        final written = await vault.createEntry(
          parentRef: personal.id,
          name: 'while-damaged',
          fields: const [],
        );
        await net.settle();
        net.onSend = null;
        net.refuseStatus = 401;
        expect(
          net.pushed.join(),
          contains(written.id),
          reason: 'the personal change went out',
        );
        expect(
          await sync.getDirtyObjectCount(),
          1,
          reason: 'marked unsent until a pull has brought it (package 3.2)',
        );
        expect(
          refusals,
          lessThan(1),
          reason: 'every fetch of the copy was refused',
        );
        expect(vault.teamLogRefusal?.cause, 'local_damaged');
        // The way out: the next sync fetches the copy again.
        await sync.sync();
        expect(vault.teamLogRefusal, isNull);
        expect(vault.teamLog?.team.genesisHash, genesis);
        expect(await sync.getDirtyObjectCount(), 0);
        File('$dir/pushed_id.txt').writeAsStringSync(written.id);
        await handshake(dir!, 'pushed');

        // 2. The account keys name another log than this phone holds and pins.
        const storage = FlutterSecureStorage();
        final keys = Uint8List.fromList([
          ...vault.signingSecretKey!,
          ...vault.encryptionSecretKey!,
        ]);
        await storage.write(
          key: 'sezam_encrypted_keypair',
          value: bytesToHex(
            CryptoService().wrapAccountKeypair(
              keys,
              other,
              Uint8List.fromList(vault.currentKek!),
              (await db.getSetting('kek_dek_id'))!,
              uid,
            ),
          ),
        );
        await relock();
        final conflict = await auth.unlockOffline(
          password: password,
        ); // before: "Wrong password"
        expect(conflict.success, isTrue, reason: conflict.error);
        expect(vault.teamLogRefusal?.cause, 'anchor_conflict');
        expect(vault.nodes[personal.id]?.name, 'mine');
        final kept = await vault.createEntry(
          parentRef: personal.id,
          name: 'while-conflict',
          fields: const [],
        );
        await net.settle();
        // The push sends the personal tree first; the pull then names the refusal.
        await expectLater(
          sync.sync(),
          throwsA(
            isA<SyncIntegrityException>().having(
              (e) => e.teamLog?.cause,
              'cause',
              'anchor_conflict',
            ),
          ),
          reason:
              'conflicting pins are never followed; the refusal names its way out',
        );
        // Before: the push refused it too, so it stayed here until a risky forget.
        File('$dir/pushed_id.txt').writeAsStringSync(kept.id);
        await handshake(dir, 'pushed_while_conflict');
        final refusal = await sync.teamLogRefusal();
        expect(refusal?.cause, 'anchor_conflict');
        expect(refusal!.offersForget, isTrue);
        final pins = await sync.pinnedTeamGenesis();
        expect(pins, ([genesis, other]..sort()));
        // Each conflicting pin is typed; one alone forgets nothing.
        await expectLater(
          sync.forgetTeamLogPin(genesis.substring(0, 16), password: password),
          throwsA(isA<FormatException>()),
        );
        // INV-8 (review e443cbc): never without the account password.
        for (final wrong in ['', '${password}x']) {
          await expectLater(
            sync.forgetTeamLogPin(
              '${genesis.substring(0, 16)} ${other.substring(0, 16)}',
              password: wrong,
            ),
            throwsA(isA<WrongPasswordRefusesForget>()),
          );
        }
        expect(await sync.pinnedTeamGenesis(), pins);
        expect(
          await sync.forgetTeamLogPin(
            '${genesis.substring(0, 16)} ${other.substring(0, 16)}',
            password: password,
          ),
          pins,
        );
        // The private change waited for no log: nothing had to be given up. It
        // is on the server, and no pull could end it so far (package 3.2).
        expect((await db.getDirtyObjects()).map((o) => o['id']), [kept.id]);
        expect(vault.entries[kept.id]?.name, 'while-conflict');
        // R17-R9s T2: left, it waits for the team's log; never the pre-log rules.
        expect(vault.teamLogRefusal?.cause, 'left_earlier_log');
        expect(
          vault.isAdmin,
          isFalse,
          reason: "not admin by the server's word after leaving a log",
        );
        expect(await readAccountTeamGenesis(uid), isNull);
        expect(await readConfirmedTeamGenesis(uid), isNull);
        await sync.sync();
        expect(
          vault.teamLog?.team.genesisHash,
          genesis,
          reason: 'followed again, as a new log',
        );
        expect(await sync.getDirtyObjectCount(), 0);
        expect(vault.nodes[personal.id]?.name, 'mine');

        // Unlocked again later: the left anchor refuses nothing.
        await relock();
        final again = await auth.unlockOffline(password: password);
        expect(again.success, isTrue, reason: again.error);
        expect(vault.teamLogRefusal, isNull);

        // 3. Capability run 411, online: trust records that cannot be read
        // (the left genesis hashes, the pin) are no password error.
        await relock();
        await storage.write(
          key: 'sezam_forgotten_team_genesis:$uid',
          value: '{',
        );
        await storage.write(
          key: 'sezam_confirmed_team_genesis:$uid',
          value: '{',
        );
        final online = await auth.unlockWithPassword(
          serverUrl: server,
          username: cfg['username'] as String,
          password: password,
        );
        expect(
          online.success,
          isTrue,
          reason: online.error,
        ); // before: "Wrong password or corrupted keypair"
        await net.settle();
        expect(vault.teamLogRefusal?.cause, 'local_damaged');
        expect(vault.nodes[personal.id]?.name, 'mine');
        // The way out: the founder confirmed again replaces both.
        final records =
            jsonDecode((await db.getSetting(teamLogRecordsSetting))!) as List;
        final founder =
            (jsonDecode((records.first as Map)['body'] as String)
                    as Map)['data']
                as Map;
        await vault.confirmTeamFounder(
          await vault.reviewTeamFounder(),
          CryptoService().computeFingerprint(
            hexToBytes(founder['signing_pk'] as String),
            hexToBytes(founder['encryption_pk'] as String),
          ),
        );
        expect(await readConfirmedTeamGenesis(uid), genesis);
        expect(await readForgottenTeamGenesis(uid), isEmpty);
        // Only the unreadable list remembered that `other` (still in the keys,
        // step 2) was left: it is a named conflict again, forgotten as before.
        expect(vault.teamLogRefusal?.cause, 'anchor_conflict');
        expect(
          await sync.forgetTeamLogPin(
            '${genesis.substring(0, 16)} ${other.substring(0, 16)}',
            password: password,
          ),
          ([genesis, other]..sort()),
        );
        expect(vault.teamLogRefusal?.cause, 'left_earlier_log');
        await sync.sync();
        expect(vault.teamLog?.team.genesisHash, genesis);

        // 4. Capability run 412: the password unlock that takes the keys from
        // the server (none opens here) with a trust record that cannot be read.
        // The server's keys name the genesis (published), so they are imported.
        await vault.confirmTeamFounder(
          await vault.reviewTeamFounder(),
          CryptoService().computeFingerprint(
            hexToBytes(founder['signing_pk'] as String),
            hexToBytes(founder['encryption_pk'] as String),
          ),
        );
        final anchored = '$password anchored';
        final published = await auth.publishTeamAnchor(
          currentPassword: password,
          newPassword: anchored,
        );
        expect(published.success, isTrue, reason: published.error);
        await net.settle();
        await sync.sync();
        for (final record in ['forgotten', 'confirmed']) {
          await relock();
          await storage.delete(key: 'sezam_encrypted_keypair');
          await storage.write(
            key: 'sezam_${record}_team_genesis:$uid',
            value: '{',
          );
          final fetched = await auth.unlockWithPassword(
            serverUrl: server,
            username: cfg['username'] as String,
            password: anchored,
          );
          expect(
            fetched.success,
            isTrue,
            reason: '$record: ${fetched.error}',
          ); // before: "Wrong password or corrupted keypair"
          await net.settle();
          expect(vault.teamLogRefusal?.cause, 'local_damaged', reason: record);
          expect(vault.nodes[personal.id]?.name, 'mine');
          await vault.confirmTeamFounder(
            await vault.reviewTeamFounder(),
            CryptoService().computeFingerprint(
              hexToBytes(founder['signing_pk'] as String),
              hexToBytes(founder['encryption_pk'] as String),
            ),
          );
          expect(await readConfirmedTeamGenesis(uid), genesis);
          final left = vault.teamLogRefusal?.cause == 'anchor_conflict';
          if (left) {
            // As in step 3: only the replaced list remembered leaving `other`.
            expect(record, 'forgotten');
            await sync.forgetTeamLogPin(
              '${genesis.substring(0, 16)} ${other.substring(0, 16)}',
              password: anchored,
            );
          }
          expect(
            vault.teamLogRefusal?.cause,
            left ? 'left_earlier_log' : null,
            reason: record,
          );
          await sync.sync();
          expect(vault.teamLog?.team.genesisHash, genesis, reason: record);
        }

        // 5. Capability run 416: the password changed on another device that
        // left this log; the server's keys name `genesis`, this phone's own keys
        // and pin `other`. Before: "Wrong password or corrupted keypair" (the
        // anchor continuity) or a refusal with the vault locked (the pin), and
        // forgetting the pin needs the vault open.
        final founderFingerprint = CryptoService().computeFingerprint(
          hexToBytes(founder['signing_pk'] as String),
          hexToBytes(founder['encryption_pk'] as String),
        );
        final ownKeys = Uint8List.fromList([
          ...vault.signingSecretKey!,
          ...vault.encryptionSecretKey!,
        ]);
        final kekDekId = (await db.getSetting('kek_dek_id'))!;
        for (final held in ['own_keys', 'pin_only']) {
          await relock();
          await storage.delete(key: 'sezam_forgotten_team_genesis:$uid');
          await storage.write(
            key: 'sezam_confirmed_team_genesis:$uid',
            value: jsonEncode({'user_id': uid, 'genesis_hash': other}),
          );
          if (held == 'own_keys') {
            // Keys from before the change, under a salt the server no longer has.
            final salt = Uint8List.fromList([
              for (final b in hexToBytes(
                (await storage.read(key: 'sezam_argon2_salt'))!,
              ))
                b ^ 0xff,
            ]);
            Future<int> param(String name) async =>
                int.parse((await storage.read(key: 'sezam_argon2_$name'))!);
            final derived = await CryptoService().deriveKEK(
              anchored,
              salt,
              exact: true,
              timeCost: await param('time_cost'),
              memoryCost: await param('memory_cost'),
              parallelism: await param('parallelism'),
            );
            await storage.write(
              key: 'sezam_argon2_salt',
              value: bytesToHex(salt),
            );
            await storage.write(
              key: 'sezam_encrypted_keypair',
              value: bytesToHex(
                CryptoService().wrapAccountKeypair(
                  ownKeys,
                  other,
                  Uint8List.sublistView(derived, 0, 32),
                  kekDekId,
                  uid,
                ),
              ),
            );
          } else {
            await storage.delete(key: 'sezam_encrypted_keypair');
          }
          final opened = await auth.unlockWithPassword(
            serverUrl: server,
            username: cfg['username'] as String,
            password: anchored,
          );
          expect(opened.success, isTrue, reason: '$held: ${opened.error}');
          await net.settle();
          expect(vault.isUnlocked, isTrue);
          expect(vault.nodes[personal.id]?.name, 'mine');
          expect(vault.teamLogRefusal?.cause, 'anchor_conflict', reason: held);
          expect(vault.teamLogRefusal!.offersForget, isTrue);
          expect(
            await readConfirmedTeamGenesis(uid),
            other,
            reason: '$held: the server keys never move the pin',
          );
          expect(await readAccountTeamGenesis(uid), genesis, reason: held);
          // The way out, on the vault just opened.
          expect(
            await sync.forgetTeamLogPin(
              '${genesis.substring(0, 16)} ${other.substring(0, 16)}',
              password: anchored,
            ),
            ([genesis, other]..sort()),
          );
          expect(vault.teamLogRefusal?.cause, 'left_earlier_log', reason: held);
          await sync.sync();
          expect(vault.teamLog?.team.genesisHash, genesis, reason: held);
          await vault.confirmTeamFounder(
            await vault.reviewTeamFounder(),
            founderFingerprint,
          );
          expect(vault.teamLogRefusal, isNull, reason: held);
        }
        CryptoService().zeroize(ownKeys);
        await relock();
      }, () => net);
      net.close();
    },
    skip: server == null || dir == null,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
