# Zjednotenie logiky do Rust jadra (fáza U)

Rozhodnutie operátora 2026-11-27: kým sa tá istá logika opravuje trikrát (desktop
Python, web JS, mobil Dart) a ešte raz na serveri, každé review nájde nové
rozdiely medzi klientmi (R17-T4: 15 zo 101 prípadov chybných headov dopadlo
v klientoch rôzne). Preto sa práca na review c02cc47 (vetva #468) zastavuje a
najprv sa duplicitná logika presunie do `core/` (`sezam-sync-core`), ako sa to
už raz urobilo so sync rozhodnutiami (docs/SYNC_SINGLE_SOURCE.md bod 4). Toto je
krok S3 z docs/ROOT_CAUSE_PLAN.md (INV-9), rozšírený o ďalšie duplicitné
pravidlá.

## 1. Čo je už v jadre

`core/src`: `gate`, `next_cursor`, `check_state`, `decide_pulled(_batch)`,
`against_held`, `missing_successor`, `order_pulled`, `parents_first`,
`plan_reapply`, `may_open_superseded`, `reseal_targets`, `rekey_due`
(≈2 100 riadkov Rust). Väzby: PyO3 (`core/py`), WASM (`core/wasm`,
`web/static/js/vendor/sezam-sync-core.js`), C ABI + Dart build hook
(`core/ffi`, `mobile/lib/services/sync_core.dart`). Jeden vstup
`json::call(op, input)`.

## 2. Inventár duplicít (r17-l @ 35626b4)

Skript `scripts/dupmap.py` (mená funkcií v ≥ 2 z desktop/web/mobil/server):
142 zdieľaných mien, 35 vo všetkých troch klientoch. Mená sa medzi jazykmi
často líšia, skutočný rozsah je väčší. Po doménach:

| Doména | Desktop / server (Py) | Web (JS) | Mobil (Dart) | Riadky ×kópie |
|---|---|---|---|---|
| **A. Team log**: kanonický JSON, `parse_body`, `validate_body`, `record_hash`, replay, `member.keys` (claim keys, retired), dotazy autority (`is_admin`, `may_write`, `may_hold_key`, `key_recipients`, `current_key`, `key_generation`, `is_stale`, `may_seal`), odmietnutia (`item_refusal`, `tombstone_refusal`, `move_refusal`, `admin_policy_refusal`, `todays_rules_refusal`), `envelope_valid`, `superseded_envelope_valid`, fork (`fork_refusal`, `fork_abandoned`, `resolve_change`), restore (`readmitted`, `restore_part_end`), `next_body` | `teamlog.py` (873; server ho kopíruje v Dockerfile ako `teamlog_core.py`), `team_log_state.py`, `team_log_fork.py`, `team_log_withdrawn.py` | `teamlog.js` (686) + časti `app.js` | `team_log.dart` (919), `write_authority.dart` (369) | ≈ 2 500 × 3 |
| **B. Autorita nad objektmi**: `sealing_dek_id`, `team_folder_above`, osobný strom (`in_personal_tree`, `is_personal_root`), `unauthorized_writes`, `log_admins`, `team_key_ids`, `held_genesis`, `named_by_team_log`, `team_log_refusal` | `sync_writers.py`, `personal_root.py`, `team_log_local.py`; server `sync.py`, `personal_tree.py`, `team_log.py` | `app.js` | `write_authority.dart`, `vault_service.dart`, `sync_service.dart` | ≈ 1 200 × 4 |
| **C. Key vouchers** (N1, N6/N7): položka = digest podpísanej správy, `vouched_entries`, `lists_of`, pravidlo zlyhania podpisovateľa | `key_vouchers.py`, `sync_vouchers.py`; server `key_vouchers.py` | `app.js` | `key_vouchers.dart` | ≈ 500 × 4 |
| **D. Podpisované správy a kanonické formáty**: `sign_auth_challenge`, `key_rotation_message`, `reseed_message`, `org_recovery_rewrap_message`, AI politika (kill switch) a AI kotva (`ai_policy_message`, `ai_anchor_message`), podpis záznamu team logu (`team_log_sig_message`), správa podpisu objektu (`verify_object_signature`), audit záznam (`parse_canonical_audit_record`, `validate_audit_dag`), `signed_fields` | `sync_common.py`, `reseed.py`, `key_rotation.py`, `sync_pull.py`, `sync_client.py`, `mcp/remote_policy.py`, `teamlog.py`; server `auth.py`, `recovery.py`, `routers/ai_policy.py` | `app.js`, `teamlog.js` | `sync_service.dart`, `key_rotation.dart`, `ai_brake_service.dart`, `team_log.dart` | ≈ 800 × 3–4 |
| **E. Dátové formáty bez tajomstiev**: AAD (`build_aad`), pre-anchor (`parse/merge/add/check`), `SZACCT01` bundle encode/decode, `padded_size`, `split_for_push`, `normalize_username`, `password_forms`/`canonical_password`, validácia KDF parametrov, `removal_archive_id`, Shamir GF(256), `state_hash` (v2 aj legacy) | `aead.py`, `padding.py`, `sync_limits.py`, `usernames.py`, `kdf.py`, `keys.py`, `dek.py`, `shamir.py`; server `schemas.py` | `app.js` | `crypto_service.dart`, `sync_limits.dart`, `password_forms.dart` | ≈ 900 × 3 |
| **F. Rozhodnutia sync orchestrácie nad team logom**: catch-up, follow fork, `fail_as_served`, re-send stratených zmien, `seal_to_rotated_members`, `revive_folders_of_unsent` | `team_log_local.py`, `team_log_fork.py`, `sync_rekey.py`, `sync_state.py` | `app.js` | `team_log_client.dart`, `sync_service.dart`, `vault_service.dart` | ≈ 1 500 × 3 |
| G. Úložisko, UI, sieť, šifrovanie/KDF (libsodium) | zostáva na platforme | | | — |

Zdroj chýb posledných review: A, B, C, F. Takmer všetky nálezy R17 (N1, N4,
N6/N7, N8, N9, T2, T4, equivocation, W2, Q2, Q3, E3) sú v týchto doménach a
opravovali sa 3–4-krát.

## 3. Rozhodnutia

1. **Podpisy overuje naďalej libsodium klienta, nie jadro.** Ed25519 v Ruste
   (`ed25519-dalek`) sa od libsodium líši na okrajoch (small-order body,
   nekanonické kódovanie A/R), a to sú presne prípady z vektorov R9-A2.
   Replay preto beží v dvoch krokoch: `team_log_checks(records)` vráti zoznam
   overení (správa, verejný kľúč, podpis) za predpokladu, že všetky
   predchádzajúce prešli. Klient ich overí svojím libsodium a zavolá
   `team_log_replay(records, verified)`, kde `verified` je počet úspešných
   overení zľava. Replay sa pri prvom neoverenom zastaví s rovnakou chybou
   ako dnes (`bad_signature` pri danom seq). Rovnako `fork_refusal` a
   vouchery.
2. **SHA-256 je v jadre** (`sha2`), lebo hash je deterministický a nemá
   okrajové prípady (`record_hash`, digest voucheru, signed digest).
3. **Šifrovanie, KDF a narábanie s tajomstvami zostávajú na platforme**
   (memzero, výkon Argon2 vo WASM). Do jadra idú len formáty bez tajomstiev
   (E): skladanie AAD, rozbor a kontrola formátov, padding, limity.
4. **Stav team logu** je JSON dokument (`state_to_json` už má web). Dotazy
   autority berú stav, nie celý log, aby sa log neprehrával pri každom
   dotaze.
5. **Server** používa to isté jadro cez PyO3 wheel. Dockerfile dostane build
   stage s Rustom (pripnutý image digestom) namiesto kopírovania
   `teamlog.py`.
6. **Staré implementácie sa mažú**, nezostávajú ako orákulum. Orákulom sú
   spoločné vektory (`tests/vectors/*.json`) a conformance scenáre; kde
   vektor chýba, pred zmazaním sa doplní zo súčasného správania desktopu a
   každý rozdiel medzi klientmi sa rozhodne a zapíše.
7. **Ráčna:** test, ktorý zlyhá, keď sa meno pravidla z jadra (zoznam v
   `core/src/json.rs`) objaví ako implementácia v kóde klienta alebo servera
   mimo tenkého obalu.

## 4. Postup (ciele vetvy U)

| Krok | Obsah | Hotové keď |
|---|---|---|
| U1 | Team log v jadre: `core/src/teamlog/` (kanonický JSON, telo, validácia, hash, replay v dvoch krokoch, dotazy, odmietnutia, fork, restore, `next_body`, `resolve_change`), operácie v `json.rs`, verzia jadra 0.3.0 | `cargo test` prejde všetkými `team_log*.json` vektormi; PyO3 diferenciálny test proti `teamlog.py` na vektoroch a náhodných logoch zo state machine |
| U2 | Desktop + server na jadre: `sezam.teamlog` je obal nad `sync_core`, logika zmazaná; server cez wheel, Docker build stage | cielené testy team logu a servera zelené; Docker image naštartuje |
| U3 | Web na jadre: `teamlog.js` obal nad WASM, logika zmazaná | `test_team_log_differential`, web vektory zelené |
| U4 | Mobil na jadre: `team_log.dart` + `write_authority.dart` obal nad FFI, logika zmazaná | Flutter vektory team logu zelené |
| U5 | Autorita nad objektmi (B) a key vouchers (C) v jadre, štyri strany prepnuté | vektory `key_vouchers*.json`, `signed_fields.json` + nové vektory pre B na všetkých stranách |
| U6 | Podpisované správy a formáty (D, E) v jadre, prepnuté | `cross_client.json`, `padding.json` + nové vektory zelené na všetkých stranách |
| U7 | Rozhodnutia orchestrácie (F) ako tabuľka „rozhodnutie → akcia“ v jadre | conformance scenáre team logu zelené na troch klientoch |
| U8 | Ráčna implementácií v CI + aktualizácia AUTHORITY_MAP, ROOT_CAUSE_PLAN (S3 hotové) | test ráčne zelený, zlyhá na vloženej kópii pravidla |
| U9 | Celé suite (Python+MariaDB, Flutter, SM) raz, push na main cez Sezam-release, CI zelené; potom návrat na vetvu #468 a preverenie, ktoré nálezy R17 ešte platia | push CI zelené |

Každý krok je samostatný commit (alebo malá séria) s testami. Počas vývoja
len lint a cielené testy, celé suite iba v U9.

Rozhodnutia U5 (kde sa klienti rozišli, `tests/authority_vectors.py`
`DECISIONS`, platí pravidlo desktopu): log rozhoduje prvý aj o objekte na
najvyššej úrovni; s logom z osobného stromu odstraňuje len jeho vlastník; pod
prvou úrovňou stromu organizácie aj odstránenie len admin (H6); priamo pod
priečinkom najvyššej úrovne odstránenie potrebuje to isté ako zápis (náhrobok
osobného priečinka je zapečatený kľúčom vlastníka). Nie je prevzaté: desktop s
logom neberie adminov priamo pod vlastným horným priečinkom; zakladateľovi je
to koreň organizácie a druhý admin by tam po odovzdaní nezapísal. Cykly rodičov
jadro blokuje celé (desktop závisel od poradia). Čo desktop vie z vlastnej
databázy (zadržané uzly, osobné stromy, granty, vlastné horné priečinky),
dostane jadro ako kontext, keď sa desktop prepne.

H2 (review a159e97, capability run 698) je v jadre: zápis pod priečinkom,
ktorý volanie ani `known_nodes` nemá, jadro zadrží (výstup `held`, nesúdi
ho), ak ho nenapísal tento účet ani účet z kontextu `vouched`; pod zadržaným
priečinkom je zadržané všetko. Desktop posiela `vouched` a pri každom pulle
vráti jadru všetko predtým zadržané; v Pythone ostáva len úložisko.
Rozhodnutie: web a mobil `vouched` neposielajú, takže nezadržiavajú nič
(nemajú trvalé úložisko zadržaných zápisov ani vlastný doklad o účtoch);
ich správanie a vektory `authority.json` sú bez zmeny. Testy:
`core/tests/authority_held.rs` (odpovede desktopového `held_back` z fa0c02f)
a `tests/test_review8_unknown_parent_h2.py`.

Pravidlo pushu (U5g): `authority::write_refusal` je jeden verdikt logu nad
zápisom priečinka/položky; súdi ním pull (`unauthorized_writes`) aj push.
Server (`_team_log_refusal`), web (`assertTeamLogAllowsWrite`), mobil
(`write_authority.dart`) a desktop (`team_folder_at_or_above`) volajú op
`authority_write_refusal` / `authority_team_folder_above`; kópie
`team_folder_above`, `item/tombstone/move_refusal` v serveri sú zmazané.

Osobný strom (U5h): `authority::personal_tree` (op `authority_personal_tree`,
vektory `tests/vectors/personal_tree.json`) dáva korene (horný priečinok
`personal`, otvorený, kľúč mimo `team_keys`, podpísaný týmto účtom), ich kľúče
(čo ostáva otvorené pri odmietnutom logu), `tree` (priečinky v strome, každý
na ceste otvorený a tento účet) a `shown` (pravidlo 3 INV-7: celá cesta pod
kľúčom koreňa, položky tohto účtu pod ním alebo pod otvoreným tier-2
kľúčom). Web (`webPersonalTree`, `refusedLogPersonalKeys`), mobil
(`refusedLogPersonalTree`, strom pre `sendableWhileRefused`) a desktop
(`in_personal_tree`, pravidlo `is_personal_root`) ho volajú. Rozhodnutia:
koreň je len priečinok najvyššej úrovne (web bral `personal` na akejkoľvek
úrovni); desktop a strom mobilu z otvorených uzlov neposielajú `own_user_id`
(držia len uzly použité podľa pravidiel autority), desktop posiela ako
`team_keys` kľúče logu a obálok. `authority_team_key_ids`: kľúče, ktoré
záznamy lokálnej kópie logu menujú, bez replayu; berie aj nekanonické telo
(viac tímových kľúčov = menej otvorených pri odmietnutom logu), desktop
predtým preskočil nekanonické. `held_genesis` a `named_by_team_log` ostávajú
na klientoch: sú to dotazy nad už replayovaným stavom alebo `record_hash`
jadra, nie samostatné pravidlo.

Podpis objektu (U6a): správu podpisu sync objektu (spec 8.2) skladá len
jadro (`key_voucher_signed_message`, `vouchers::signed_message`). Web
(`signSyncObject`, `signedObjectMessage`), mobil (`buildSyncSignatureData`)
a server (`_verify_sync_signature`, predtým orezával dlhé id) ju volajú;
desktop už od U5a. Pole, ktoré správa presne neudrží, sa odmietne (web
predtým pri podpise verziu orezal `>>> 0`). Vektory
`cross_client.json` `sync_signature` v `core/tests/cross_client_vectors.rs`.

Formáty (U6b, `core/src/formats.rs`): AAD obálky (`aad`, verzia mimo u32 sa
odmietne), `padded_size`, `split_for_push` (klient posiela veľkosti objektov
v bajtoch svojho JSON enkódera, jadro vráti počty v dávkach) a
`normalize_username` (NFC + orezanie zjednotenej množiny znakov). Desktop
(`aead.build_aad`, `padding.padded_size`, `sync_limits.split_for_push`,
`usernames`), server (`schemas.normalize_username`), web (`app.js`) a mobil
(`crypto_service`, `sync_limits`, `auth_service`) volajú jadro, ich kópie a
konštanty limitov sú zmazané. Vektory `tests/vectors/formats.json`
(115 mien, 31 okrajových znakov, 22 delení) v `core/tests/formats_vectors.rs`.
Node harnessy webu načítajú `sezam-sync-core.js` a čakajú `SezamSyncCore.ready`.

Podpisované správy (U6c, `core/src/messages.rs`): prihlásenie
(`auth_challenge_message`, aj dôkaz aktuálneho kľúča), certifikát rotácie
kľúča, reseed/rejoin a org-recovery rewrap. Server (`auth.py`,
`routers/recovery.py`), desktop (`sync_common`, `reseed`, `key_rotation`),
web (`signAuthChallenge`, `keyRotationMessage`, `orgRecoveryRewrapMessage`) a
mobil (`signAuthChallenge`, `keyRotationMessage`, `rejoinMessage`) volajú
jadro; kontexty (`sezam-…-v1`) sú len v jadre. `reseed_message` v Pythone
berie `rejoin=` namiesto bajtov kontextu. Id, ktoré správa presne neudrží, sa
odmietne (server ho predtým orezal na 26 bajtov). Vektory
`tests/vectors/signed_messages.json` (zo servera pred zmenou) v
`core/tests/signed_messages_vectors.rs`, `tests/test_signed_messages_vectors.py`
(desktop, server, web) a `mobile/test/signed_messages_vectors_test.dart`.

Kľúčový krúžok účtu (U9, capability review 716, `core/src/keyring.rs`): ktorým
archivovaným podpisovým kľúčom z `GET /api/users/{id}/keys` klient verí
(reťaz certifikátov rotácie od nástupcu, pri uloženej autorizácii aj podpis
starého kľúča, review 688edcb V4). Predtým tri kópie (desktop
`key_ring_from_response`, web `verifyArchivedKeyChain`, mobil slučka v
`sync_service.dart`), ktoré na tú istú odpoveď odpovedali rôzne. Rozhodnutie:
archív bez `successor_signing_pk` alebo `rotation_signature` (chýba, null,
prázdny) je legacy a preskočí sa; akékoľvek iné chybné pole certifikovaného
archívu (chýbajúci alebo nesediaci `key_fingerprint`, kľúč nie 32 bajtov, zlý
hex, pole nie reťazec) odmietne celú odpoveď; najviac 64 archívov (toľko server
posiela, `routers/users.py`), 65 sa odmietne. Predtým desktop prijal 65 a
archív bez odtlačku potichu preskočil, web a mobil odmietli. Jadro parsuje a
menuje podpisy (`key_ring_checks`), klient ich overí svojím libsodium a jadro
prejde reťaz (`key_ring`, dvojice podpis/šifrovací kľúč v poradí reťaze; web
odtiaľ berie aj šifrovacie kľúče). Obaly: desktop `sync_common.key_ring`, web
`keyRing`, mobil `keyRing` (`key_vouchers.dart`). Vektory s ručne písanými
odpoveďami `tests/vectors/key_ring.json` (`tests/key_ring_vectors.py`) v
`core/tests/key_ring_vectors.rs`, `tests/test_key_ring_vectors.py` (desktop,
web) a `mobile/test/key_ring_vectors_test.dart`.

Audit záznam (U6d, `core/src/audit.rs`): podpisované bajty (`audit_message`),
sync payload (`audit_payload`, kanonický JSON ako Python `json.dumps` s
`ensure_ascii`), parse stiahnutého záznamu (`audit_parse`: úplný, kanonický,
verzia 2, nezmazaný, bez seba v rodičoch; vráti aj podpisované bajty) a DAG
(`audit_dag`: všetci rodičia, žiadny cyklus). Desktop (`AuditLog._build_canonical`,
`serialize_audit_row`, `_parse_audit_payload`, `_validate_audit_dag`; vlastná
kontrola verzie v `_apply_audit` zmazaná), web (`parseCanonicalAuditRecord`,
`buildAuditCanonical`, DAG vo `verifyAuditGraph`) a mobil (tie isté mená +
`validateAuditDag`; vlastná kontrola zmazaného objektu zmazaná) volajú jadro.
Overenie podpisu ostáva v libsodium platformy. Oprava: web a mobil porovnávali
payload so svojím JSON enkóderom, ktorý necháva ne-ASCII znaky, a desktopový
záznam s takou akciou odmietli. Sprísnenie: base64 detailov len v kanonickom
tvare (desktop predtým prijal nenulové výplňové bity, web a mobil nie). Web
berie podpisované bajty z parse jadra (JS číslo nad 2**53 časovú pečiatku
presne neudrží). Vektory `tests/vectors/audit.json` (z desktopu pred zmenou:
24 správ, 24 payloadov, 18 parse, 30 odmietnutí, 8 DAG) v
`core/tests/audit_vectors.rs`, `tests/test_audit_vectors.py` (desktop, web) a
`mobile/test/audit_vectors_test.dart`.

Pre-anchor a SZACCT (U6e, `core/src/account.rs`): stavy hesiel pred kotvou
(`pre_anchor_parse`, `pre_anchor_merge`, `pre_anchor_add`; rozsahy uložených
KDF parametrov) a účtový balík (`account_bundle_encode` vráti verziu a chvost
okolo kľúčov, `account_bundle_decode` druh balíka z dĺžky, verzie a bajtov od
72). Kľúčový materiál do jadra nejde (pravidlo 3): kontrolu KEK
(SHA-256 s labelom), privátne kľúče balíka a overenie pk legacy 96 B balíka
robí platforma; balík kratší ako 104 B posiela len dĺžku. Desktop
(`aead.parse/merge/add_pre_anchor`, `encode_account_keypair`,
`decode_account_bundle`), web (`parsePreAnchor`, `mergePreAnchor`,
`addPreAnchor`, `encode/decodeAccountKeypair`) a mobil (tie isté mená v
`CryptoService`) volajú jadro. Oprava: desktopové `merge_pre_anchor` pridalo
stav, ktorý druhá strana mala dvakrát, dvakrát a duplikát vytlačil skutočný
stav z 8 miest (web a mobil ho zlúčili). Vektory `tests/vectors/account_bundle.json`
(z desktopu pred zmenou; merge podľa webu, `desktop_before` pri 8 prípadoch)
v `core/tests/account_bundle_vectors.rs`, `tests/test_account_bundle_vectors.py`
(desktop, web) a `mobile/test/account_bundle_vectors_test.dart`.

AI politika, AI kotva a podpis záznamu team logu (U6f, capability run 703):
inventár U6 ich vynechal. `ai_policy_message` a `ai_anchor_message` v
`core/src/messages.rs` (user id presne 26 ASCII znakov, epocha 1..2**63-1,
kotva a MAC po 32 bajtov); `team_log_sig_message` v `core/src/teamlog/ops.rs`
(doména + ASCII text tela). Server (`routers/ai_policy.py`), desktop
(`mcp/remote_policy.py`, `teamlog.sign_record`), web (`teamlog.js signRecord`)
a mobil (`AiBrakeService.policyMessage`, `TeamLog.sigMessage`) volajú jadro;
kontexty a domény v klientoch zmazané (desktopové `SIG/HASH/NEW_KEY_DOMAIN`
ostali len v generátore `tests/team_log_vectors.py`). Oprava: serverová kópia
skladala politiku aj pre epochu 0 (desktop a mobil ju odmietli; endpoint ju
chránila len schéma). Vektory v `tests/vectors/signed_messages.json`
(`ai_policy` 30 + 7 odmietnutí, `ai_anchor` 16 + 7, `team_log_sig` 3 + 1, z
desktopu pred zmenou a rovné serverovej kópii).

State hash (U6g, `core/src/formats.rs state_hash`): vzorec v3 (prefix
`sezam-state-v3`, element 159 B, triedenie, SHA-256 rodiča, typu a cieľového
používateľa, prázdny rodič či cieľ = 32 nulových bajtov). Platforma posiela
`payload_hash` (SHA-256 svojich bajtov payloadu, ako pri voucheroch), id,
verziu, `parent_ref`, `is_deleted`, `object_type` a `target_user_id` (všetky
povinné; R11 časť 3 zmazala vzorec bez nich, časť 5.6 pridala typ a cieľ). Desktop
(`sync_common.compute_state_hash`), web (`computeWebStateHash`) a mobil
(`computeStateHash`) sú tenké obaly. Oprava: mobil verziu nad u32 ticho orezal (`setUint32`), takže
verzia 2**32 dala hash verzie 0; jadro ju odmietne ako desktop. Zjednotené: web
pripúšťal len id presne 26 bajtov, teraz ako desktop a mobil kratšie doplnené
NUL. Vektory: `cross_client.json` (`state_hash`, `state_hash_v2`) na všetkých
stranách a `formats.json` (`state_hash` 5 prípadov + `state_hash_refused` 12, z
desktopu pred zmenou) v `core/tests/formats_vectors.rs`.

KDF parametre (U6g-kdf, `core/src/kdf.rs`): hranice Argon2id raz.
`account_kdf_refusal` (účet: čas 2..20, pamäť 64..256 MiB, `stored` do 1 GiB
pre parametre spred stropu, vlákna 1..8, `hash_len` 64; `local` = parametre,
s ktorými bol trezor vyrobený, znížia dno ako v review d615826) a
`sezam_key_kdf_refusal` (.sezam-key: soľ 16..64, čas 1..20, pamäť od 8 MiB po
strop, vlákna 1..16). Server (`AccountKdfParams`/`StoredAccountKdfParams`
validátor), desktop (`server_account_kdf`, `_validate_sezam_key_kdf`), web
(`normalizeKdfParams`, `validateSezamKeyKdf`, `passwordReopensPreAnchor`) a
mobil (`accountKdfParams`, `_validateSezamKeyMetadata`) volajú jadro;
`WEB_FLOOR_*`, `ARGON2_HARD_FLOOR/ACCOUNT_MAX`, `accountKdfMaxMemoryCost`
zmazané. Derivácia ostáva na platforme. Zjednotené: web slabšie parametre
zdvihol na dno (KEK, ktorý účet nemá) a chýbajúce doplnil, teraz ich odmietne
ako mobil; desktop nemal strop (vlákna 9, 1 GiB pri zmene hesla inde prijal);
mobil ignoroval `hash_len`. Vektory `tests/vectors/kdf.json` (1955 účet + 2595
.sezam-key, zo servera/desktopu pred zmenou) v `core/tests/kdf_vectors.rs`,
`tests/test_kdf_vectors.py` (server, desktop, web) a
`mobile/test/kdf_vectors_test.dart`. Web testy, ktoré vyberajú funkcie z
`app.js`, načítajú jadro cez `tests/node_support.with_sync_core`.

Archív re-key, ktorý odobral člena (U6i, `core/src/rekey_archive.rs`):
`removal_archive_messages` (vstupy kľúčovaného hashu: label
`sezam-rekey-archive-v1\0` / `sezam-rekey-removed-v1\0` + id nového kľúča
ASCII + NUL + id člena UTF-8), `removal_archive_id` (10 znakov času ULID + 2 ×
8 znakov Crockford z digestov) a `removal_archive_check` (true/false/None ako
desktopové `archive_removed`). BLAKE2b pod novým DEK robí platforma (pravidlo
3). Desktop (`dek.removal_archive_id`, `archive_removed`) a web
(`removalArchiveId`; `rekeyArchiveChars` zmazané) volajú jadro; mobil id len
číta ako ULID. Zjednotené: web hashoval aj id kľúča mimo ASCII, desktop ho
odmietol; teraz ho odmietnu obe. Vektory `tests/vectors/rekey_archive.json` (20
prípadov, 160 kontrol, 10 odmietnutí, z desktopu pred zmenou) v
`core/tests/rekey_archive_vectors.rs` a `tests/test_rekey_archive_vectors.py`
(desktop, web).

`password_forms` (review 11 časť 5.6, R11-P2-6d): operácia jadra
`password_forms` (`core/src/kdf.rs`) vráti NFC formu hesla (`canonical`) a
formy na skúšanie (NFC, ako napísané, NFD bez opakovaní) podľa tabuliek
Unicode 16 a novších. Každá platforma mala vlastné tabuľky (Python 3.11
Unicode 14, `unorm_dart`, ICU prehliadača), takže heslo s novšími znakmi
(Kirat Rai, Tulu-Tigalari, Gurung Khema, Todhri) dalo na rôznych klientoch
iný vstup KDF. Desktop `kdf.canonical_password`/`password_forms`, web
`canonicalPassword`/`passwordForms` a mobil `password_forms.dart` jadro volajú;
balík `unorm_dart` je preč. Heslo jadro len normalizuje, Argon2 zostáva na
platforme. Vektory `tests/vectors/password_forms.json` (26 hesiel: NFC/NFD,
singletony Å/Ω, Hangul, výnimky kompozície, NBSP a ligatúra bez NFKC, mimo
BMP, kompozície Unicode 16) čítajú `core/tests/kdf_vectors.rs`,
`tests/test_password_forms_shamir_vectors.py` (desktop, web),
`mobile/test/password_forms_vectors_test.dart` a riadok `password_forms` v
`tests/test_core_differential.py`.

Shamir GF(256) (U6j): výnimka z riadku E podľa pravidla 3 — pracuje s
podielmi obnovovacieho kľúča, preto zostáva na platformách a jadro ho nemá.
Kópie drží rovnaké zdieľaný súbor vektorov, ktorý musí prejsť každá strana:
`tests/vectors/shamir.json` (7 rozdelení s danými koeficientmi, 28 zložení,
5 + 7 odmietnutí) na desktope a webe (mobil org recovery nemá). Zjednotené:
webové `shamirSplit`/`shamirReconstruct` neodmietali zlé parametre ani
podiely (kratší podiel sa čítal ako nuly a dal zlý kľúč bez chyby, index 0
alebo 256, jediný podiel); teraz odmietajú ako desktop. Obe pravidlá vektorov
sú tým pádom mimo ráčny U8 (nie sú v `core/src/json.rs`); U8 ich stráži
testom, že tieto súbory vektorov existujú a testy každej strany ich čítajú.

Stratená zmena urobená znova (U7a, `core/src/teamlog/resolve.rs`, otázka
`resolve_change` v `team_log_ask`): dáta, s ktorými zmena z fronty ide na
log, aký je teraz, alebo null, keď ju log už má; odmietnutia
`founded_elsewhere`, `removed_meanwhile` (`_seen`), `folder_key_moved` a
`not_remade`. Kľúče `_…` sú fronty a neodchádzajú. Desktop
(`team_log_state.resolve_change` → `teamlog.resolve_change`), web
(`TL.resolveChange`) a mobil (`TeamLog.resolveChange`) sú tenké obaly.
Zjednotené: web a mobil nepoznali genesis ani member.keys (vyhodili
`not_remade`; volajú ich len pre `REMADE_KINDS`, takže sa nič nezmenilo),
desktop vrátil dáta druhu, ktorý log nemá; teraz `not_remade` všade.
Vektory `tests/vectors/resolve_change.json` (82 prípadov na dvoch stavoch, z
desktopu pred zmenou) v `core/tests/resolve_change_vectors.rs` a
`tests/test_resolve_change_vectors.py`; web a mobil cez
`tests/test_r16_fork_following.py` a `mobile/test/r16_fork_following_test.dart`.

Verdikt nad logom servera (U7b, `core/src/teamlog/follow.rs`): tri kroky
`team_log_follow_plan` (z toho, čo zariadenie drží: kópia, piny, pripnutá a
potvrdená genesis, opustený log; a hlavy z pullu → `none` / `same` /
`fetch {since, upto}` / `check_served` / `refused`), `team_log_follow_served`
(`check_served` podľa prvého záznamu, ktorý server dá; goal #440) a
`team_log_follow_caught_up` (po stiahnutí a replayi: piny, chyba replayu,
dosiahnutá hlava, genesis hlavy, stiahnuté záznamy, ktoré zariadenie stiahlo
späť, TL7 → `accept` / `refused`). Odmietnutie nesie `cause`, `detail` a
`forget`; zoznam príčin je `team_log_mismatch_causes` (desktop
`MISMATCH_CAUSES`, web `teamLogMismatch`, mobil `teamLogMismatchForget` ho
berú z jadra, ich tabuľky sú zmazané). Klienti len sťahujú, overujú podpisy
(libsodium), ukladajú a pri `went_back`/`differs`/`does_not_replay` skúšajú
nasledovať fork (U7d). Desktop `_sync_team_log`/`_catch_up_team_log`/
`_refuse_as_served`, web `syncWebTeamLog`/`catchUpWebTeamLog` a mobil
`syncTeamLog`/`_catchUpTeamLog` sú tenké obaly. Piny: webový a mobilný pin
checkpointu aj desktopová hlava poškodenej kópie sú `pins: [{seq, hashes}]`.
Zjednotené (desktop ako web a mobil): genesis hlavy sa porovná aj pri
pripnutej genesis; keď server drží stiahnutý záznam a zároveň nedosiahne
hlavu, príčina je `short_of_head` (desktop dal `differs`); pin rozdielny v
stiahnutých záznamoch má prednosť pred chybou replayu ďalšej strany. Vektory
`tests/vectors/team_log_mismatch.json` (65 prípadov orákula) v
`core/tests/team_log_follow_vectors.rs`, `tests/test_inv7_forget_offer.py`
(desktop, web) a `mobile/test/team_log_mismatch_vectors_test.dart`.

Nasledovanie forku (U7d, `core/src/teamlog/fork_follow.rs`): `team_log_fork_follows`
(ktoré príčiny hľadajú fork: `went_back`, `differs`, `does_not_replay`),
`team_log_fork_split` (piny kópie, bod forku podľa hashov, `fork_refusal` →
`stand` / `refusal` / `fork {fork, missing, relink}`) a po replayi záznamov
servera u klienta `team_log_fork_take` (hlava a hash, TL7, `REMADE_KINDS`,
najviac jedno prepojenie rotácie a jeho podmienky z desktopového
`rotation_linked_again`, `fork_abandoned` → `stand` / `follow {remake, link,
abandoned}`). Desktop `team_log_fork.follow_fork`, web `followWebTeamLogFork`
a mobil `_followFork` len sťahujú, overujú podpisy, robia zmeny znova a
ukladajú; ich `REQUEUED_KINDS`/`REMADE_KINDS`/`remadeKinds`, porovnania
hashov, kontroly pinu a hlavy a zoznamy príčin sú zmazané. Starý kľúč
rotácie desktop číta len pri `relink`; desktop piny neposiela (pin má len
poškodená kópia, a tá fork nenasleduje). Zjednotené: mobil skúša fork aj bez `ownUserId` ako desktop a web (jadro bez účtu dá
`refusal` alebo `stand`). Vektory `tests/vectors/team_log_fork_follow.json`
(23 prípadov z desktopu pred zmenou) v `core/tests/team_log_fork_follow_vectors.rs`,
`tests/test_team_log_fork_follow_vectors.py` (desktop, web) a
`mobile/test/team_log_fork_follow_vectors_test.dart`.

Zapečatenie členovi po rotácii a oživenie priečinkov (U7e):
`team_log_rotated_seals` (`core/src/teamlog/rotated.rs`: záznamy
`member.keys` po značke, admin, potvrdený zakladateľ, čakajúci re-key,
členovia, ktorých vyberá odoslanie čakajúce vo fronte, a priečinky, ktoré
odoslanie z fronty nechá zastarané → `{seal: [{folder, dek_id, user_id,
encryption_pk, level}], advance}`) a `revive_folders` (`core/src/revive.rs`:
zmazané priečinky s prácou vo fronte, verzia nad náhrobkom aj nad každou
verziou, ktorú zariadenie poslalo, R16-Z SM18). Desktop
`_seal_to_rotated_members`/`_revive_folders_of_unsent`, web
`sealToRotatedMembers`/`reviveFoldersOfUnsentWork` a mobil
`reviveFoldersOfUnsent` len otvárajú a pečatia (kľúč, ktorý nedrží, a obálku,
ktorú už zapečatil, preskočia), posielajú a posúvajú značku; mobil kľúče
tímu nepečatí. Zjednotené (web a mobil ako desktop): oživený priečinok ide
nad poslednú poslanú verziu (web a mobil dávali náhrobok + 1); webový
neadmin posunie značku ako desktop (predtým ju nechal stáť). Vektory
`tests/vectors/rotated_seals.json` (16 prípadov) a
`tests/vectors/revive_folders.json` (8) z desktopu pred zmenou v
`core/tests/rotated_revive_vectors.rs`, `tests/test_rotated_revive_vectors.py`
(desktop, WASM) a `mobile/test/revive_folders_vectors_test.dart`.

Odmietnutie vlastnej kópie (U7f, capability run 707, `core/src/teamlog/local.rs`):
`team_log_local_refusal` (záznam dôvery, ktorý sa neotvorí → `local_damaged`
`trust`; kľúče účtu menujú iný log než potvrdená genesis, pin alebo držaná
genesis a nie je medzi opustenými → `anchor_conflict`; chyba replayu alebo
uložených hashov kópie → `local_damaged` `copy`; inak null) a
`team_log_held_genesis` (prvý záznam platí len s rovnakým uloženým hashom,
run 418). Desktop `_local_team_state`/`record_account_anchor`/
`import_account_anchor`, web `webLocalTeamLogRefusal` a mobil `_loadTeamLog`
len čítajú, otvárajú a replayujú (libsodium) a hlásia chybu; ich porovnania
(`_anchor_conflicts`, inline výnimka opustenej genesis) sú zmazané.
Zjednotené (mobil ako desktop a web): genesis v zozname opustených nie je
konflikt. Vektory `tests/vectors/team_log_local_refusal.json` (223 prípadov
z desktopu pred zmenou) v `core/tests/team_log_local_refusal_vectors.rs`,
`tests/test_team_log_local_refusal_vectors.py` (desktop, WASM) a
`mobile/test/team_log_local_refusal_vectors_test.dart`.

Pin z kľúčov účtu (U7f, capability run 709, `team_log_anchor_pin`): pri
odomknutí a importe kľúčov jadro vráti `{note, pin, conflict}` — `note` je
genesis kľúčov, ktorú si zariadenie zapíše (žiadna, ak ju opustilo), `pin`
či sa stane potvrdenou genesis (nie pri zázname dôvery, ktorý sa neotvorí,
ani pri konflikte; poškodená kópia na tom nič nemení) a `conflict` či
zariadenie pinuje alebo drží iný log (import kľúče odmietne, odomknutie nikdy).
Volajú ho desktop `record_account_anchor`/`import_account_anchor`, web
`importAccountTeamAnchor`/`keepTeamAnchor` a mobil `recordAccountTeamGenesis`/
`importAccountTeamGenesis`/`keepAccountTeamGenesis`; mobil mu dáva aj
držanú kópiu a pin checkpointu (`VaultService.heldTeamLogPins`). Zmazané:
štyri inline kontroly opustenej genesis a pravidlo mobilu „pinuj, keď nič nie
je potvrdené“. Zjednotené (mobil a web ako desktop): kópia alebo checkpoint
iného logu bránia pinu; import na mobile ich odmietne ako `anchor_conflict`.
Vektory `tests/vectors/team_log_anchor_pin.json` (329 prípadov z desktopu na
bb12402) v `core/tests/team_log_anchor_pin_vectors.rs`,
`tests/test_team_log_anchor_pin_vectors.py` (desktop, WASM) a
`mobile/test/team_log_anchor_pin_vectors_test.dart`.

U7 hotové: conformance scenáre team logu (`tests/test_sync_conformance.py -k
"member or rotat or team_log or restored or withholds_keys"`) na desktope,
webe a mobile 22 prešlo, 5 preskočených (výnimky 4a: web bez grant a
rotate_identity, mobil bez grant, revoke a rotate_identity).

Ráčna (U8, `tests/test_core_ratchet.py`, beží v CI s `python -m pytest -q`):
operácie jadra číta z tabuliek `run(op, …)` a `ask(state, name, …)` v
`core/src/` (viac ako 90). Funkcia v `src/sezam`, `server/app`,
`web/static/js` (bez `vendor/`) alebo `mobile/lib` pomenovaná po niektorej
(snake_case aj camelCase, s predponou `team_log_`/`authority_` aj bez nej),
ktorej telo nevolá jadro (`sync_core.call`, `SezamSyncCore.call`, `syncCore`,
pomocníci obalov `call`/`ask`/`answer`, serverové `_core_message`, modul
`sezam.teamlog`) ani funkciu toho istého súboru, ktorá ho volá, test zhodí.
Že zahryzne, overuje vložená kópia pravidla do skutočného súboru každej strany
(desktop, server, web `app.js` a `teamlog.js`, mobil). Výnimka s menom, no inou
vecou: `sync_rekey.py` `current_key` (reťaz archívov odobratia tohto
zariadenia, nie `current_key` team logu). Pravidlá na platformách (U6j) stráži
tým, že `shamir.json` existuje a testy strán ho čítajú.

Inventár kontextov `sezam-*` mimo `core/` (git grep v `src`, `server/app`,
`web/static/js`, `mobile/lib`, po U6i): všetky podpisované a hashované formáty
bez tajomstva sú v jadre. Zámerne mimo jadra, s tajomstvom (pravidlo 3):
`sezam-pre-anchor-kek-v1` (SHA-256 nad KEK), `sezam-org-recovery-v1/v2` (HKDF
soľ a AAD nad tajomstvom obnovy). Len na serveri, jedna kópia (nie duplikát
medzi stranami): `sezam-auth-challenge-v1` a `sezam-recovery-unlock-v1` (HMAC
a hash pod serverovým tajomstvom). `sezam-key-vouchers-v2` je v jadre
(desktop má kópiu konštanty len v odtlačku vlastnej cache, `_voucher_fingerprint`). Ostatné výskyty sú mená
súborov a vlákien.

Známe zlyhanie mimo vetvy U: `tests/test_review13_handover_rekey.py::
test_the_new_admin_rekeys_what_the_former_admin_held` (409 „target_user_id is
admin only“) padá od R17 commitu e55ddb8 (7f9a191 zelené); opraviť pred U9.
Tiež `tests/test_review6_sync_client_split.py::test_no_sync_module_grows_back_past_the_limit`:
`sync_client.py` má 1319 riadkov (limit 1300) od R17 commitu 35626b4; pred U9
zmenšiť (jadro z neho môže ubrať pri U7).
Tiež `tests/test_sync_state_machine.py::test_sync_state_machine_team_founder_takes_over_an_org_recovery_without_the_anchor`
(„A: push failed (before)“ po rotácii identity) padá aj s desktopom a serverom z
1b2b7f7; a `mobile/test/lockout_review_test.dart` „#5 .sezam-key import …
another account or keypair“ padá pri CRLF checkoute (výrez tela `importSezamKey`
končí na `\r\n`).

Rozpracovaný stav #480 je odložený v `git stash` na `r17-l`
(„R17 #480 WIP before unification pause“) a v `%TEMP%\r17_480_wip.patch`.

Port #480 na jadro (vetva `port480`): pravidlá z WIP, ktoré klienti písali
každý zvlášť, sú v jadre, nie späť v klientoch:
- T4 chybný head pullu: `team_log_head_check` (`core/src/teamlog/follow.rs`,
  `malformed_head`); `team_log_follow_plan` ho pýta sám. Vektory
  `tests/vectors/team_log_mismatch.json` (160 prípadov).
- T2 zariadenie bez logu, ktoré jeden opustilo: `team_log_none_held`
  (`core/src/teamlog/local.rs`, `left_earlier_log`, `forget: false`); pýta
  sa desktop (`no_log_held`, aj priame čítanie `_local_team_state`) a
  telefón (`_loadTeamLog`). a web (`webLocalTeamLogRefusal`, z neho aj `webIsAdmin`; capability review 719: web mal vlastné pravidlo cez piny bez zabudnutých logov). Volania, ktoré sa pýtajú servera (pull, forget), to nechávajú follow plan pullu (`left_earlier_log`). Každý klient ho musí volať: `test_every_client_calls_the_rules_each_applies` v `tests/test_core_ratchet.py`. Zakladanie nového logu je cesta von: klient sa
  vtedy nepýta. Čakanie na nový log je jeden text (`WAITS_FOR_NEW_LOG`),
  rovnaký v pulli. Test `core/tests/team_log_none_held.rs`.
- Upozornenie na equivocation: `equivocation_warning` (`core/src/pull.rs`),
  slová, ktoré desktop, web a telefón písali každý sám.
