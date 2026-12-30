# Známe obmedzenia

Pravidlo od RC1 (2026-12-03): vydanie blokuje len beh CI pri pushi
(`.github/workflows/tests.yml`, joby `commits`, `python`, `host`, `docker`,
`core`, `mobile`). Obsahuje aj deterministický krátky beh stavového testu
a uložené programy (`tests/property_programs.json`, `tests/property_seeds.txt`).

Dlhé náhodné behy (`stateful-deep`, `stateful-phone`, `mutants`) bežia v noci
a ručne len informačne. Workflow pri nich nezčervenie. Do opravy sa berie iba
pád, ktorý sa týka bežného používania:

- jeden admin a členovia,
- pozvanie a odobratie člena,
- zdieľanie priečinka,
- rotácia kľúča alebo zmena hesla,
- sync medzi desktopom, webom a mobilom.

Čo ostane neopravené, zapíše sa jednou vetou do zoznamu
[Známe otvorené](#známe-otvorené) na konci. Ako sa chyba našla a opravila, patrí
do správy commitu a do jeho testu, nie sem.

## Bežné scenáre (blokujú vydanie)

Pevné pomenované príbehy proti skutočnému serveru, bez náhodných kombinácií.
Bežia pri každom pushi. Ich preskočenie v CI je chyba
(`tests/acceptance.py`, `EVERYDAY`). Scenáre v `tests/conformance/*.json`
bežia na desktope, webe aj mobile (`test_sync_conformance.py`).

| Oblasť | Scenáre |
|---|---|
| Jeden admin, viac zariadení | `basic_crud`, `rename_move_elsewhere`, `conflict_use_server`; nové zariadenie na konci každého scenára; `test_integration_client_server.py` (druhé zariadenie heslom) |
| Pozvanie a odobratie člena | `client_grants_member`, `client_revokes_member`, `member_revoked_under_an_unsent_write`; `test_team_log_desktop_changes.py` |
| Zdieľanie | `client_grants_member`, `member_writes_in_shared_folder`, `ref_shares_the_clients_folder` (priečinok z webu alebo mobilu zdieľa desktop); `test_rc1_member_edits_admin_item.py` |
| Rotácia kľúča a hesla | `client_rotates_identity_with_a_member`, `ref_rotates_identity_with_a_member`, `member_rotates_identity`; zmena hesla desktop → web → mobil a späť (`test_cross_client_password_change.py`) |
| Sync desktop, web, mobil | každý scenár vyššie na všetkých troch klientoch; nový mobil sa pripojí k účtu heslom (`test_cross_client_password_change.py`) |

Web a mobil nezdieľajú ani nerotujú identitu (`CLIENT_LACKS`). Tieto kroky
robí v scenári desktop toho istého účtu. Člen „bob“ je v scenároch desktop.

## Zmena hesla, vlastných kľúčov a dielov obnovy

Od kroku 3.1 (`docs/ROOT_CAUSE_PLAN.md`) sa zmena spraví na serveri, alebo sa
nestane nič; ako to beží, je v TECHNICKA_DOKUMENTACIA.md 10.2. Z toho ostáva:

- Bez spojenia sa heslo, kľúče ani diely nezmenia. Povie to hláška a doterajšie
  heslo platí.
- Po zmene hesla alebo kľúčov desktop, `sezam status` aj GUI povedia, že diely
  treba vytlačiť znova (`sezam org-recovery-setup --replace`): na serveri
  otvárajú kľúč spred zmeny. Na zariadení, ktoré ich má, trezor otvoria ďalej.
  Po obnove dielmi (`sezam org-recovery`) platia tie isté.
- Diely nastavia nové heslo len so serverom. Ak server zanikol navždy a heslo je
  zabudnuté, diely trezor otvoria na čítanie (`sezam org-recovery` to
  ponúkne), nové heslo na tom istom trezore nenastavia.
- Organizácia zo staršej verzie s viacerými účtami, bez denníka tímu, ktorej
  server stratil registráciu dielov: jediný admin so zabudnutým heslom tiež len
  číta. S heslom to vyrieši `sezam team-log init`.
- Zmena, ktorú začala a nedokončila staršia verzia, stojí sync, kým ju tá istá
  staršia verzia nedokončí (`sezam push`). Trezor sa otvorí a číta.
  Stránka je vždy tá zo servera, starú verziu nemá: nedokončenú zmenu zo
  staršej stránky zahodí prvé prihlásenie heslom, ktoré má server, a prihlásenie
  heslom, ktoré sa naň nedostalo, povie, že platí to spred zmeny. Ak bola tá
  zmena obnovou dielmi a server ju prijal, diely treba nastaviť znova.
- Kým odobratie člena čaká na odoslanie, desktop aj stránka zmenu hesla odmietnu
  (do kroku 3.3).
- Keď na zmenu hesla nepríde vôbec žiadna odpoveď, zariadenie to povie
  („Nepotvrdené, overuje sa“) a ostane pri doterajšom hesle; ďalšia
  synchronizácia si vypýta nové, ak ho server prijal. Dovtedy otvára toto
  zariadenie staré heslo a nové zariadenia nové.
- Server obnovený zo zálohy spred zmeny vlastných kľúčov člena (nie admina),
  ktorú ešte nevidelo žiadne zariadenie admina: denník tímu o nej vie len to
  jedno zariadenie a vrátiť ho nesmie. Trezor na ňom otvorí a číta heslom ako
  doteraz, ale nesynchronizuje sa (`The server's team log went back`), rovnako
  ako pred krokom 3.1. Člen sa pripojí na novom trezore heslom, ktoré má teraz
  server. Doriešiť to má krok 4.

## Obnova servera po strate dát

Server môže prísť o dáta: obnoví sa zo zálohy, stratí tímový denník alebo sa
znova naplní z jedného zariadenia (reseed). Pravidlo (b), operátor
2026-12-03: **vyhrá stav servera.** Nič sa automaticky nezlučuje ani znova
neposiela. Zariadenie hlási, že server išiel späť, a nič nepošle, kým
používateľ nespraví tento postup:

1. Admin na zariadení s najnovším tímovým denníkom: `sezam server reseed`
   (prázdny server) alebo nič (server obnovený zo zálohy denník má).
2. Ostatní členovia: `sezam server rejoin` (na mobile to ponúkne Sync). Po
   obnove zo zálohy len tí, ktorých účet vznikol až po zálohe. Kto má len
   webovú stránku, sa takto nevráti: jeho zapečatené kľúče držal len server.
   Admin ho odoberie (`sezam revoke-user USER_ID`) a pozve znova.
3. Každé zariadenie: `sezam pull --full-resync` (desktop), na webe a v mobile
   potvrdiť otázku o obnove servera. Čo zariadenie neodoslalo alebo čo server
   stratil, sa **neodošle**: pred prevzatím stavu servera sa uloží do súboru
   (desktop: šifrovaná kópia trezoru vedľa trezoru, `--export-dirty PATH`
   vyberie miesto, `sezam restore PATH` ju otvorí; web: stiahnutý JSON; mobil:
   záloha v aplikácii). Web aj mobil ju vedia ručne vrátiť v Nastaveniach
   (Import neodoslaných zmien). Zmenu položky, ktorú medzitým zmenilo iné
   zariadenie, vráti web ako konflikt: „Keep my changes“ ju pošle, „Use the
   server's version“ zahodí, Retry ju len pomenuje. Prežije aj zmenu hesla
   inde (R13 i16: predtým konflikt z importu nebol vo fronte, „Keep my changes“
   s ním nespravilo nič a po zmene hesla inde zmizol bez slova;
   `tests/test_r13_i16_imported_conflict_is_the_users.py`). Tú istú otázku
   vyvolá aj server, ktorý o svojej hlave dvakrát klame; kto odpovie nie,
   nechá si frontu. Desktopová kópia drží celý trezor zariadenia,
   aj to, čo odoslalo a server stratil. `sezam restore PATH` je cesta von na
   jeden krok (R13 d13-sae1): keď odpoveď full resyncu ukáže, že server išiel
   späť (rovnaká brána ako pri pulle, aj keď pred full resyncom nebežal pull),
   kópia nesie príznak rollbacku; obnovená sa synchronizuje od nuly a najprv
   znova zaradí, čo zariadenie odoslalo a server stratil. Kópiu, ktorú server
   má, nahradí len keď ju samo odoslalo alebo keď na nej úprava stojí; pri
   každej inej (medzitým ju napísal niekto iný) sa opýta
   (`tests/test_the_saved_copy_goes_up_after_a_restore.py`). Kópia uložená proti
   serveru, ktorý späť nešiel, príznak nemá: čo iné zariadenie medzitým zmazalo
   a GC servera zozbieral, sa po jej obnove znova neodošle
   (`tests/test_r13_saved_copy_restores_in_one_step.py`).
4. Admin znova zdieľa priečinky, ktorých zdieľanie server stratil
   (`sezam grant-access`), keď sa členovia znova pripojili. Full resync adminovho
   desktopu (`sezam pull --full-resync`, aj ten v `sezam server rejoin`) ich
   vypíše: každý grant tohto účtu, ktorý zariadenie držalo a ktorého člen
   (stále v tíme, nie vo fronte na odobratie) teraz nemá obálku aktuálneho kľúča
   priečinka, s hotovým príkazom `sezam grant-access USER_ID FOLDER_ID [--write]`
   (review 13, odporúčanie 6). Grant, ktorý držalo len iné zariadenie účtu,
   vypíše full resync toho zariadenia. Príkaz prejde aj vtedy, keď iné
   zariadenie priečinok medzitým prekľúčovalo a člen má obálku na nižšej úrovni.
   Ak grant ostal v tímovom denníku niektorého zariadenia, kľúč príde sám (R13
   lost grant, D, nižšie). Zmeny kľúčov (rotácia
   identity, odobratie člena), ktoré server stratil, sa urobia znova.

**Heslo zmenené po zálohe platí ďalej**, staré ostane mŕtve: server ho vezme zo
súboru `team-changes.log` vedľa záloh. Ten je preto rovnako citlivý ako záloha.
Hranice:

- Bez toho súboru (iný stroj, len samotná záloha) platia heslá zo zálohy. Kto
  heslo menil pre únik, nech ho zmení znova.
- Zmenu identity (`sezam rotate-identity`) súbor nevráti, obnova ju len
  vymenuje. Platí posledné heslo spred nej.
- Podiely obnovy organizácie, ktoré platili pri zálohe, po vrátení novšieho
  hesla admina neplatia, ako po každej zmene hesla: admin ich vytlačí znova
  (`sezam org-recovery-setup --replace`). Keď nevie ani heslo, pomôže ďalší
  bod: so starším heslom platia aj staré podiely.
- Nové heslo, ktoré nikto nevie alebo zvolil niekto cudzí: obnoviť tú istú
  zálohu znova s `--old-password MENO`. Heslo zo zálohy dostane len menovaný,
  ostatným ostane novšie. Po cudzom treba aj nové kľúče (`sezam rotate-identity`).
- Záloha z času, keď platilo opustené heslo (aj `-before-restore`), ho účtu s
  vlastnými kľúčmi vráti a jeho novšie heslo neprijme. Pomôže obnoviť najnovšiu
  zálohu, alebo tú pôvodnú s `--old-password MENO`.
- Súbor sa nesmie presunúť, zmazať ani nahradiť starším: ďalšia obnova by
  oživila uniknuté heslá všetkým. Kto doň smie písať, vie účtu vrátiť staršie
  heslo alebo ho vymknúť aj za behu servera, bez obnovy.
- Súbor drží zapečatené kľúče pod starými heslami natrvalo, aj keď ich databáza
  po 30 dňoch alebo na žiadosť vlastníka zmaže. Kto má súbor a staré heslo,
  otvorí nimi kľúče identity.
- Keď server spadne skôr, než riadok zapíše (zlomok sekundy, pri plnom alebo
  zaseknutom disku dlhšie), a databáza sa vráti, platí heslo zo zálohy.
- Keď server už bežal s obrazom disku starším než súbor, posledné je heslo z
  obrazu. Účtu bez vlastných kľúčov (len číta zdieľané priečinky) ho nechá aj
  obnova novšej zálohy. Pomôže `--old-password MENO`, alebo heslo zmeniť znova.

Testy: `tests/test_s2_login_records.py`, `tests/test_s2_login_records_mariadb.py`,
mutanty LR1 až LR39.

Keď server príde **len o časť databázy** (napr. riadky tabuľky `team_log`),
neobsluhuje nikoho, kým prevádzkovateľ neobnoví celú zálohu
(`docs/TECHNICKA_DOKUMENTACIA.md` 16.7). Jednu tabuľku neopravuje. Potom platí
postup vyššie. Pred serverom, ktorý klame, to nechráni: kontroly na
zariadeniach platia bez zmeny.

Scenáre: `server_restored_from_backup`, `own_write_only_the_client_had`
(`tests/conformance/`), na desktope, webe aj mobile.

Známe pády hĺbkového testu v tejto oblasti:

| Kde | Čo sa stane |
|---|---|
| ručný beh 47009352588 (32ffff8), TeamLogMachine | Zariadenie po obnove servera zo zálohy hlási „The server went back…“ a nič nepošle, kým sa nespustí `sezam pull --full-resync`. Toto je zamýšľané správanie, test však čakal automatické ustálenie. |
| lokálny gate (seed 66), SecondAdminMachine | Server stratil denník, obnovil sa bez posledného re-key priečinka. Po plnom resyncu web nemôže vytvoriť položku v tom priečinku („sealed with another folder's team key“). |
| uložené programy/seedy vyradené z push behu v #528 (R18 #518 3f75395: „m7 rejoin write_acl denied…“, „m6 sync raises Invalid audit signature…“; R19 #523 46984167524; programy `r18-0-folder-key-moved-retry`, `r19-phone-resync-own-key`, `r19-phone-rejoin-lost-folder`), SecondAdminMachine/TeamLogMachine | Strata databázy servera alebo obnova zo zálohy, reseed, rejoin a k tomu odovzdanie admin roly alebo čakajúci re-key priečinka. Po plnom resyncu podľa pravidla (b) chýba priečinok, ktorý napísalo iné zariadenie („written on A is gone everywhere“), člen nemá obálku k zdieľanému priečinku, alebo web odmietne premenovanie („folder waits for a re-key“). Dáta sú v uloženej kópii; zdieľanie a re-key admin urobí znova (krok 4). |
| nočný beh 47257938954 (de4a889), SecondAdminMachine, blob `AXicjVDLCsJADEyKBUUvalV6…` | Dve straty databázy servera, dva reseedy z rôznych zariadení, rejoin, strata tímového denníka a falšovanie záznamov členom. Desktop člena m6 potom nepošle tri položky („sealed with a key this push may not add“). |
| nočný beh 47257938954 (de4a889), TeamLogMachine, blob `AXiclZDdSoJREEX39jPRUEJE…` | Dve straty databázy servera a reseedy z rôznych zariadení, medzi nimi prevzatie rotovaných kľúčov a zmazanie zdieľaného priečinka. Člen m6 nemá živú obálku k zdieľanému priečinku; admin ho zdieľa znova (krok 4). |
| review 11, SecondAdminMachine seed 424243 (2 bloby) | Strata tímového denníka a obnova zo zálohy počas odovzdávania admin roly cez dvoch členov, k tomu server, ktorý podpisuje objekty uniknutým (retired) kľúčom. Člen m7 príde o obálku zdieľaného priečinka, alebo sa sync neustáli (zmena čaká ako `held_for_retired_key`). |
| review 11, SecondAdminMachine seed 31415 | Rotácia identity, AI „off“ offline, odovzdanie roly členovi so starým kľúčom admina a konflikt „keep server“ po podpise uniknutým kľúčom. Člen m6 nemá obálky priečinka („Dropped the pending re-key for member None“). |
| `test_sync_state_machine_folder_back_on_the_key_of_a_withdrawn_grant` (R16-Z SM24a), SecondAdminMachine | Zdieľaný priečinok zmaže iné zariadenie a server (pred krokom 4.1) jeho tombstone zozbiera; zariadenie, ktoré ho medzitým premenovalo, ho po plnom resyncu podľa (b) nevráti. Tímový denník ho však stále vedie: keď druhý admin potom odoberie člena, ktorý ho mal, re-key nemá čo prekľúčovať a odovzdanie roly admina hlási „1 team folder(s) wait for a re-key“. Do RC1 to blokovalo len automatické vrátenie priečinka. |

### Prihlásenie, kým server nemá rotáciu identity (R13 d26-tl)

Notebook B zmenil kľúče účtu (`sezam rotate-identity`), server prišiel o
databázu a naplnil ho notebook A, ktorý o zmene nevedel. Full resync B vráti
denník, ten starý kľúč vyradí; B sa hneď spýta na heslo, ktoré má teraz server,
a rotáciu pošle znova. Kým sa tak nestane (B stratilo spojenie), server
odmietne A, stránku aj telefón účtu (`identity_key_retired`) a hláška povie, čo
treba: otvoriť Sezam na zariadení, kde sa kľúče menili, a synchronizovať ho.
Hneď potom sa stránka aj telefón prihlásia tým istým heslom a ukážu všetko; čo
stránka neodoslala, ostalo v prehliadači a odíde.

Keď je B stratené navždy skôr, než ju poslalo:

- Člen: `sezam allow-key-reset` od admina, `sezam rotate-identity`, `sezam
  team-log readmit`.
- Jediný admin: reset mu nemá kto povoliť. Správca servera spustí server na
  novej prázdnej databáze (starú si nechá) a A ho naplní znova (`sezam server
  reseed`). Účet má potom starý kľúč; ak sa menil pre únik, zmeňte ho znova.
  Člen, ktorý videl denník od B, dostane pri `sezam server rejoin` hlášku s
  cestou von: po najbližšej zmene v tíme (admin znova zdieľa priečinok) `sezam
  team-log follow-server ODTLAČOK`, potom `rejoin` a potvrdenie odtlačku.
- Otvorené (ďalšia verzia): ak A medzitým denník s novým kľúčom samo
  stiahlo (`sezam team-log status`, odobratie člena), reseed ho vráti na
  server a A ostane odmietnuté; kľúč, ktorý tím vedie, už nikto nemá. Dáta sa
  nestratia: A ich má ďalej a `sezam export --format bitwarden` ich prenesie do
  nového trezoru a nového tímu. Pred stratou admina varuje `sezam status`
  (`lone_admin_without_recovery`).

Testy: `tests/test_r13_sign_in_waits_for_a_rotation.py`, programy
`TeamLogMachine-r13-d26-tl-*`, mutanty RW1 až RW7.

Nový telefón (R13 i19): prvé prihlásenie sa v tom čase odmietne tou istou
hláškou, na telefóne nič neostane a keď ju B pošle (alebo po reseede, keď je B
stratené) to isté prihlásenie prejde, aj na telefóne, ktorý to už skúšal.
Telefón, ktorý trezor už má, sa odomkne, píše ďalej a pri synchronizácii povie
to isté. Testy: `tests/test_r13_phone_sign_in_waits_for_a_rotation.py`, program
`TeamLogMachine-r13-i19-phone-signs-in-while-a-rotation-waits`, mutanty PR1 až
PR6.

Desktop člena si medzitým nechá bokom, čo A podpísalo vyradeným kľúčom
(`held_for_retired_key`), aj zmazania. Ak server tie zmazania zozbieral (pred krokom
4.1 po 90 dňoch, dnes už nie) skôr, než B poslalo rotáciu, nikto ich už znova nepošle a
desktop do R13 i19 čakal navždy, hoci mal všetko ostatné. Teraz na zmazanie,
ktoré zoznam servera od 0 už nemá a ktorého položku desktop nedrží, prestane
čakať. Zoznam od 0 si naň vypýta znova vždy, keď hranica GC servera
(`gc_floor_seq`) to zmazanie dosiahne alebo sa za ním posunie, takže nezáleží na
tom, či sa desktop pred GC synchronizoval. Hranica je bez podpisu: vymyslená
stojí najviac jeden zoznam navyše, čakanie sama neukončí. Ostáva:

- Ak člen tú položku drží, zoznam bez podpisu zmazanie nedokáže (R12-N1).
  Položka ostane a zmazanie čaká, kým to používateľ neukončí. `sezam status` to
  od R13 i25 hovorí: zmazanie už žiadny pull neprinesie, člen sa má opýtať, či
  ho druhý účet naozaj urobil, a potom spustiť `sezam push` a `sezam pull
  --full-resync`. Ten vezme stav servera (bez položky) a predtým uloží kópiu
  trezora aj s neodoslanou prácou. Zmazať položku u seba člen spravidla nesmie
  (nie je jej autor). `sezam pull --drop-held` ukončí len čakanie, položka
  ostane. Telefón člena túto radu ešte nemá: hovorí ako predtým.
- Telefón člena si zoznam od 0 sám nevypýta (ako pri x2 nižšie), takže na
  zozbierané zmazanie upozorňuje pri každej synchronizácii, kým nedostane plný
  resync alebo sa nepripojí znova. Dáta má všetky a posiela ďalej.

Testy tohto čakania odišli v kroku L1-3 zjednodušenia (server od kroku 4.1 nič
nezozbiera, stav si vyrábali ručne); kód odíde v kroku L1-6.

### Nový telefón, kým server nemá tímový denník (R13 i17)

Kľúče účtu menujú tímový denník (u pozvaného člena vždy, u admina od prvej
zmeny hesla). Keď server denník stratil aj s druhou kópiou, nový telefón sa k
účtu nepripojí a ostane bez zmeny: nemá čím overiť, komu tím patrí. Hláška
povie, na čo čakať: admin na svojom desktope spustí `sezam pull`, ten denník
na server vráti, a prihlásenie potom prejde. Stránka a nový desktop v tom
istom čase otvoria len osobné položky a tím odmietnu; po návrate denníka
ukážu všetko.

Keď je denník stratený navždy, admin ho na desktope opustí (`sezam team-log
forget-pin`), založí nový (`sezam team-log init`) a nový denník sa zverejní v
kľúčoch účtu s novým heslom, z desktopu (`sezam team-log publish-anchor`)
alebo zo stránky (Dôvera tímu: zabudnúť, potvrdiť zakladateľa, zverejniť).
Telefón sa potom prihlási novým heslom, aj keď to predtým skúšal. Do
`4d25c41` si z neúspešného pokusu nechal starý denník a pri správnom hesle
navždy hlásil „Nespravne heslo“.

Ostáva: telefón, ktorý si starý denník potvrdil sám (QR kód) alebo si ho
nechal z pokusu so staršou verziou aplikácie, prihlásenie odmietne ďalej.
Teraz však povie, že kľúče účtu menujú iný denník, nie že heslo je zlé.
Pomôže vymazať dáta aplikácie (Android; vlastný trezor telefónu, ak ho má,
treba najprv exportovať).

Testy: `tests/test_r13_phone_sign_in_waits_for_the_log.py`,
`mobile/test/r13_phone_first_sign_in_lost_log_test.dart`, program
`TeamLogMachine-r13-i17-phone-signs-in-while-the-log-is-lost`, mutanty PL1 až
PL15.

### Odobratý člen, ktorého denník servera nepoznal (R13 lost grant, A)

Server môže stratiť koniec tímového denníka (alebo ho schválne odrezať). Admin
potom odoberie člena, ktorého denník nemenuje. Do `298a1b4` o tom nevznikol
záznam: desktop nevymenil žiadny kľúč (člen ďalej čítal nové tajomstvá) a
zariadenie s dlhším denníkom člena vrátilo do tímu, keď svoje stratené zmeny
robilo znova.

Pravidlo teraz (`src/sezam/vault/unnamed_removal.py`, stránka
`webTeamRekeyPlan` a `SezamTeamLog.forkRemovals`, telefón `teamLogForkRemovals`):

- Odobratie sa podpíše ako dvojica `member.add` + `member.remove` v jednom
  zápise. Podpíše ju len príkaz admina, nikdy stav účtu zo servera ani značka
  re-key. Denník potom člena menuje ako odobratého a všetky zariadenia sa
  riadia len ním.
- Kľúče v dvojici nie sú nikdy tie, ktoré o účte tvrdí server, a nikto sa naň
  nepýta. Ak denník člena už niekedy menoval, sú to kľúče z denníka. Inak sú to
  haše ID účtu (`teamlog.removal_keys`, `SezamTeamLog.removalKeys`), ku ktorým
  nikto nemá súkromný kľúč. Každé zariadenie ich spozná a neberie ich ako kľúče
  toho účtu: nerozhodujú, čí podpis platí.
- Server teda môže z dvojice nechať len `member.add`, ale nikomu tým nedá kľúč,
  ku ktorému by mal súkromnú časť. Zdieľanie a odovzdanie role takému členovi
  desktop odmietne a povie prečo; `sezam revoke-user` odobratie dokončí. Ak ide
  o kľúče, ktoré denník menoval už predtým, je to to isté, ako keby server
  denník odrezal pred odobratím: kľúč je členov vlastný a skôr potvrdený.
- Server dvojicu prijme, nech o účte vedie čokoľvek (aj čakajúci, zrušený či
  chýbajúci účet), a to aj pri obnove denníka. Samotné `member.add` s takými
  kľúčmi neprijme; výnimkou je koniec jednej časti dlhšej obnovy.
- Účet, na ktorý je zapečatená nejaká obálka, nie je neschválená pozvánka, nech
  server hovorí čokoľvek: odobratie sa podpíše.
- Re-key vezme všetky obálky takého člena na kľúčoch, ktoré zariadenie otvára,
  nech ich zapečatil ktokoľvek, aj obálku na kľúči, ktorý denník stratil (jeho
  archív otvára súčasný kľúč priečinka).
- Zariadenie, ktoré robí stratené zmeny znova, vynechá tie, ktoré odobratému
  členovi niečo dávali (aj obe polovice odovzdania role). Ostatné urobí.
- Zariadenie iného člena na ne nečaká. Ani na druhú polovicu odovzdania role
  odobratému, teda na to, že sa admin sám vzdal role, ak tesne nasleduje. Na
  všetko ostatné, čo sa stratilo, čaká ako predtým. Zo záznamov, ktoré už
  podpísal nový admin, sa nečaká len na tie, čo dávali niečo členovi, ktorého
  bývalý admin odobral tiež (review 3, N2); na ostatné áno, teda aj na re-key,
  ktorý nový admin urobí pre každý tímový priečinok pri prvej synchronizácii.
  Bývalý admin preto môže s pomocou servera vziať odovzdanie späť len dovtedy,
  kým nový admin kľúče nevymenil, teda kým sám drží všetky súčasné kľúče.
- Priečinok, ktorý sa stratil z denníka spolu s členom, sa vráti s oboma kľúčmi.

Cesta späť, keď bol odobratý omylom, je rovnaká ako pri každom odobratom: účet
je zrušený, `sezam team-log add-member` berie len schválený účet a server účet,
ktorý denník odobral, sám znova nezapne. Človek teda potrebuje novú pozvánku a
nový účet.

Čo ostáva:

- Server, ktorý odreže denník **a** pred odoberajúcim zariadením skryje aj
  obálku člena, nenechá nič, podľa čoho by sa kľúč vymenil. Vymení sa, keď
  obálka príde.
- Server, ktorý dvojicu odmietne (aj starší server bez tejto zmeny): účet je
  zrušený, desktop kľúče vymení a povie, že iné zariadenie môže člena vrátiť a
  že treba `sezam revoke-user` zopakovať. Stránka odobratie ohlási ako
  neúspešné.
- Účet, ktorý server vedie ako čakajúci a o ktorom zariadenie nemá obálku, sa
  berie ako neschválená pozvánka: zruší sa len na serveri, bez záznamu. Server,
  ktorý to o schválenom členovi klame, tým odobratie do denníka nepustí.
- Ak denník člena menuje ako odobratého a server povie, že účet je zrušený
  alebo že ho nepozná, odobratie sa nepodpisuje znova. Server, ktorý to klame o členovi pustenom späť
  v stratenej časti, tým odobratie do denníka nepustí a zariadenie s dlhším
  denníkom ho môže pustiť späť.
- Záznamy, ktoré v stratenej časti podpísal sám odobratý člen ako admin, nikto
  znova neurobí: zariadenie, ktoré ich videlo, čaká; cesta von je „Nasledovať
  denník servera“ (`sezam team-log follow-server`).
- Ako na `298a1b4`: ak denník servera člena **menuje**, druhé zariadenie ho
  odoberie a prvé ho v stratenej časti samo odobralo a neskôr, iným zápisom,
  pustilo späť, prvé ho pustí späť znova. Nevie, že ide o iné odobratie než to
  svoje. Kľúč tým hneď nedostane (D, nižšie), no denník ho zas menuje: dostane
  ho pri najbližšom re-key priečinka, ku ktorému má prístup. Odobratie treba
  zopakovať. (Ak išlo o jeden zápis, `sezam team-log readmit`, neplatí to.)
- Priečinok, ktorý denník stratil, stránka pri odobratí odmietne prekľúčovať
  („Atomic batch conflict“), kým sa denník nevráti; desktop to urobí a ostatní
  jeho členovia dostanú nový kľúč s ďalším syncom (D, nižšie).

Testy: `tests/test_r13_removal_unnamed.py` (skutočný server; desktop, stránka,
telefón), mutanty RU4–RU52, RUw1–RUw19, RUp1–RUp10;
server: `tests/test_r13_removal_unnamed_server.py`.

### Obnovený grant prinesie aj kľúč (R13 lost grant, D)

Keď sa zo zálohy vráti **celá databáza**, grant môže ostať v denníku niektorého
zariadenia, ale obálka s kľúčom zmizla. Zariadenie záznam urobí znova alebo
denník vráti; do `ce3b0de` však nikto neposlal kľúč a člen ostal vonku natrvalo:
denník ho menoval, priečinok neotvoril a jeho zápis ostatní nevideli.

- Kľúč pošle adminov desktop alebo adminova stránka, ktorá kľúč priečinka má, a
  to pri najbližšom syncu: každému, koho denník menuje na priečinku a kto na
  súčasnom kľúči nemá obálku s úrovňou z denníka. Nezáleží na tom, ktoré
  zariadenie grant urobilo znova.
- **Telefón** záznam urobí znova, ale tímové kľúče nepečatí. Člen čaká na
  adminov desktop alebo stránku. Zdieľať priečinok (`grant-access`) vie len
  desktop; stránka ani telefón takú funkciu nemajú.
- **Kto bol niekedy odobratý, kľúč sám nedostane.** Po takej strate môže byť
  jeho pustenie späť staršie než posledné odobratie. Zariadenie to pozná z
  denníka alebo zo značky re-key, aj keď je za ďalšou stratenou výmenou kľúča
  (zníženie prístupu niekoho iného), a kľúč nepošle ani vtedy, keď mu k zapísanej
  výmene kľúča chýba archív so značkou. Desktop to zapíše do logu aj s príkazom
  `sezam grant-access USER_ID FOLDER_ID [--write]`; ten kľúč pošle. „Was removed
  from the team before“ napíše, len keď to denník alebo značka hovorí; pri
  chýbajúcom archíve napíše, že to mohol byť on. Stránka mlčí.
- Priečinok, ktorý čaká na re-key, a priečinok, ktorého vlastný stratený re-key
  zariadenie ešte len vráti do denníka, sa nepečatí.
- Priečinok vytvorený a zdieľaný až po zálohe, keď tím zmenilo ako prvé iné
  zariadenie: denník ho zas menuje, no zmizol s databázou. Pečatiť niet čo;
  treba ho vytvoriť a zdieľať znova (obsah je v kópii, ktorú full resync uložil).
  Odovzdaniu roly admina taký priečinok neprekáža (padalo na `IntegrityError`;
  `tests/test_r13_handover_after_a_lost_folder.py`, mutant GK27).
- Stránka pošle ten istý kľúč najviac raz za prihlásenie, aby jej server, ktorý
  obálky skrýva, nevypýtal nové pri každom syncu.
- Záloha staršia než príchod niektorého člena: server jeho účet nepozná a obálku
  pre neho odmietne, kým sa nevráti (`sezam server rejoin`). Ostatní na to
  nečakajú; stránka mu obálku skúša poslať pri každom syncu.
- Ak sa stratilo zníženie aj následné zvýšenie prístupu a iné zariadenie admina
  člena medzitým znížilo znova, zvýšenie sa znova neurobí. Zariadenie člena,
  ktoré ho videlo, čaká; cesta von je „Nasledovať denník servera“.

Polovica strateného znovuprijatia: `sezam team-log readmit` podpíše
`member.remove` a `member.add` naraz. Ak sa táto dvojica stratila a iné
zariadenie člena odobralo, každé zariadenie, ktoré ju videlo, denník servera
natrvalo odmietlo („it holds one half of the readmit“), aj pri
`follow-server` a full resyncu. Teraz takú dvojicu a všetko, čo sa o členovi
stratilo pred ňou, vynechá (`unnamed_removal.without_half_readmits`, stránka
`SezamTeamLog.withoutHalfReadmits`, telefón `teamLogWithoutHalfReadmits`) a
platí to, čo je na serveri. Pravidlo jadra sa nemenilo.

Ak stratená dvojica začína presne tam, kde končí obnovený denník, je nové
odobratie bajt po bajte jej prvou polovicou. Jadro nič neodmietne a zariadenie
by druhú polovicu urobilo znova. Preto sa také odobratie berie ako urobené na
serveri (`unnamed_removal.first_half`, stránka `forkRemovals`, telefón
`teamLogForkRemovals`): člen ostane vonku a nič, čo dostal po ňom, sa nevráti.
Rovnako to dopadne, keď admin člena bez priečinka odobral, hneď ďalším zápisom
pustil späť a stratil sa práve ten druhý zápis: z denníka sa to nedá odlíšiť,
admin ho pustí späť znova. Ak boli v stratenej časti hneď od jej začiatku **dve**
znovuprijatia toho istého člena, pravidlo nestačí: druhé sa urobí znova, člen je
zas v tíme a odobratie treba zopakovať; zariadenie iného člena môže čakať na
„Nasledovať denník servera“ a re-key desktopu môže ostať odmietnutý, kým sa
nezruší (`sezam abandon-rekey`). Rovnako je to na `ce3b0de`. Ak server príde len o koniec denníka a nikto na ňom
nič nezapísal, zariadenie stratené záznamy vráti ako predtým.

Testy: `tests/test_r13_grant_key.py`, `tests/test_r13_grant_key_readmit.py`,
`tests/test_r13_grant_key_rules.py`; mutanty GK1–GK29, GKw1–GKw31, GKp1–GKp6.

## Súbežná rotácia identity na dvoch zariadeniach jedného účtu

| Kde | Čo sa stane |
|---|---|
| ručný beh 47009352588 (32ffff8), SecondAdminMachine | Zariadenie A rotuje identitu, odpoveď sa stratí. Zariadenie B prevezme kľúče a pošle zmeny. Ďalší push z A skončí chybou 409 „Atomic batch conflict“. |
| ručný beh 47009352588 (32ffff8), SecondAdminMachine | Po rotácii na inom zariadení B nevypne AI („Local key epoch is stale“), kým sa neprihlási aktuálnym heslom. Hláška vedie k riešeniu. |
| review 11, TeamLogMachine seed 777001 (a SyncMachine 515151) | To isté: „off“ sa neukotví na serveri, kým zariadenie neprevezme kľúče rotované inde. Lokálne „off“ platí hneď (R11-P0-5). Blob 515151 sa lokálne neprejaví ani na de4a889. |
| review 12, SyncMachine seed 7070707: „po prevzatí kľúčov odoslanie skončí 403“ | Neprejavilo sa. Na d70aba5: seed 7070707 pri 300 príkladoch (CI stateful-deep) bez 403; cielené hľadanie 128 kombinácií (rotácia/zmena hesla × strata odpovede × obnova servera × člen v denníku) so sondou na každú odpoveď 401/403: žiadny 403 na POST po úspešnom prevzatí kľúčov. Jediný 403 pri odosielaní: server obnovený zo zálohy stratil zmenu hesla aj rotáciu → push dostane 403 `wrong_current_password` (správne, server má staré heslo) a následné `sezam abandon-pending-change` zlyhalo („missing this device's authenticated anchor“), zariadenie už nič neposlalo. Opravené v R12-N7d (fa54781, `test_sync_state_machine_restore_loses_a_password_change_and_the_rotation_on_it`). |

## Známe otvorené po R12 (review 13)

Stop-pravidlo R12: rozhodujúci beh seedu 120504 a ručný beh 48687804982
na `5daefb7` (stateful-deep, stateful-phone, mutants). Štyri protipríklady
R12 neopravilo. Každý zlyhá rovnako už na `d70aba5` (review 12), R12 ich
teda nespôsobilo. Replay: `tests/known_open_programs.json`, test
`tests/test_r12_known_open.py` (strict xfail: keď oprava jeden z nich
zazelená, test zčervená a program sa presunie do
`tests/property_programs.json`).

| Program | Kde | Čo sa stane |
|---|---|---|
| `TeamLogMachine-r12-run48687804982-tl` | ručný beh 48687804982, stateful-deep | Opravené. Konflikt re-key opravený v R13 (nižšie). Neskoršie zlyhanie (webová stránka admina ukázala ako nečitateľné priečinky pod priečinkom zmazaným inde; ich kópie na serveri boli zmazané a zapečatené kľúčom, ktorý log po handover re-key vyradil) opravil plán WP3: neodoslané zmazanie sa pred odoslaním zapečatí znova aktuálnym kľúčom priečinka. Program je v `tests/property_programs.json`; `tests/known_open_programs.json` je prázdny. |

Opravené v R13: `x1` (seed 120504, reseed → „DEK not found“). Príčiny boli
dve: (a) obálku na kľúč priečinka, ktorý vyrobil iný účet a ktorý reseed
neposiela, prázdny server odmietol („envelope references unknown DEK“) a
konflikt zastavil reseed pred záverečným pullom a handover re-key; teraz
obálka ostane vo fronte. (b) Kópiu, ktorú záverečný pull rejoinu zadržal,
neskorší pull nechal ako equivocation a člen ju znova zapečatil na nový
kľúč; teraz vyhrá kópia servera ako pri rejoine. Replay:
`tests/property_programs.json` `SecondAdminMachine-r13-x1-reseed`. Zvyšné
tri programy rovnaká oprava nezazelenala.

Opravené v R13: `x2` (seed 120504, „sync did not settle in 6 rounds“; B držalo
1 neodoslanú zmenu a 1 zadržanú pre kľúč, ktorý team log vyradil). Zariadenie
B zaostávalo za kópiou položky po re-key (verzia 3 na serveri). Server mu tú
verziu raz podal podpísanú znova vyradeným kľúčom účtu, pod iným priečinkom a
s novým commit číslom; B ju zadržalo (`held_for_retired_key`) a jeho kurzor sa
posunul na to číslo. Server potom znova držal pravú kópiu pod pôvodným číslom,
teda za kurzorom B: žiadny pull ju už nepriniesol. Zadržaná kópia už nebola
kópiou servera a nikto ju nepotvrdí; vlastná zmena B na tej položke (pečať na
nový kľúč priečinka, postavená na verzii 2) bola pri každom pushi konflikt
verzií a stav menoval len „`sezam push` ich odošle“. Konať mohol iba
používateľ B (`sezam pull --drop-held`, plný resync) a ustálenie mu slovo
nedalo. V tom behu sa nič nestratilo (zmena B bola nová pečať toho istého
obsahu), ale každá ďalšia úprava tej položky na B by ostala neodoslaná navždy
a úprava z A by sa na B neukázala.

Pull si teraz sám vypýta zoznam servera od 0 (ako po 410, R11-P0-4; fronta
ostáva, čo zoznam vynechá, ostáva a je pomenované), keď delta (a) neprinesie
objekt, ktorého kópiu zariadenie zadržalo pre vyradený kľúč, raz na kópiu,
alebo (b) nevysvetlí konflikt verzií z pushu, raz na kópiu, ktorú konflikt
menuje (`src/sezam/vault/sync_reask.py`). Pravá kópia nahradí zadržanú a so
zmenou zariadenia sa stretne ako bežný konflikt. Ak zoznam od 0 končí pod
kontrolným bodom zariadenia (server vzal späť commit zadržanej kópie a odvtedy
nič nepribudlo), pull ho odmietne ako doteraz (ROLLBACK WARNING) a hláška
teraz menuje plný resync. Zoznam vypýtaný po delte, ktorá nič nepriniesla,
končí u poctivého servera na commite kontrolného bodu; s hashom stavu z
kontrolného bodu sa neporovnáva, lebo ten odvtedy posunula neodoslaná práca
zariadenia a to, čo každý pull upratuje lokálne, nie server. (Prvá verzia
opravy ho porovnávala: poctivý server vyzeral pri každom pulle ako server,
ktorý sa vrátil, zmena hesla bola odmietnutá a hláška posielala používateľa
na plný resync.) Každá kópia v zozname sa posudzuje podpisom a team logom ako
pri každom pulle; delta, ktorá prinesie objekty a neposunie kurzor, je
odmietnutá ako doteraz. Test:
`tests/test_r13_x2_push_conflict_no_pull_explains.py`.

Čo z x2 ostáva: telefón má rovnaký kurzor aj rovnaké zadržanie a túto opravu
nemá (`mobile/` sa v tomto kole nedal zostaviť); web začína každú reláciu
zoznamom od 0. Server, ktorý kópiu vynechá aj zo zoznamu od 0 alebo ďalej
podáva kópiu podpísanú vyradeným kľúčom, zariadenie nepresvedčí: zmena ostane
vo fronte, zadržanie s cestou von `--drop-held` platí ako doteraz a zoznam od 0
sa pre tú istú kópiu druhý raz nepýta. Zoznam od 0, ktorý končí pod kontrolným
bodom, lebo posledný commit, ktorý zariadenie videlo, bol tombstone a server ho
medzitým zozbieral (pred krokom 4.1, bez jediného commitu odvtedy),
desktop nerozozná od servera, ktorý sa vrátil: jeho kontrolný bod nenesie hash
živých objektov, ktorým to jadro (`check_state`, `gc_explains`) vie vysvetliť.
Stane sa to len vtedy, keď posledný commit je zmazanie od člena (zmazanie od
admina nasleduje audit záznam, ktorý sa nezbiera) a do GC nikto nič neodoslal.

Opravené v R13: `sa` (ručný beh 48687804982, „m6 has an envelope of a folder's
current key the log gives them no access to“). Program je v
`tests/property_programs.json` ako
`SecondAdminMachine-r13-r12sa-remade-grant-waits-in-the-queue`. Sonda ukázala
dve veci:

- Medzera orákula, nie únik kľúča. A zdieľalo priečinok s m6 (obálka aj
  `access.set` v jednej požiadavke). Server stratil tímový log, B (druhé
  zariadenie admina, ktoré grant nestiahlo) vrátilo svoju kratšiu kópiu
  a zapísalo na ňu odobratie m7. Pull na A nasledoval log servera
  (`team_log_fork.follow_fork`): záznam grantu z kópie A odišiel a `access.set`
  čaká vo fronte A na najbližší push, ktorý ho urobí znova. Orákulum
  dovoľovalo grantu čakať v kópii logu zariadenia, nie v jeho fronte. Teraz to
  dovolí len pre grant, ktorého záznam server stratil, vo fronte zariadenia
  admina, ktorý obálku podpísal; po ustálení nič (útočný test
  `tests/test_r13_remade_grant_waits_in_the_queue.py`, mutant FQ1).
- Chyba produktu (trieda x1, opravená). Zariadenie, ktoré obálku stiahlo
  v okne, keď log servera grant nemal (desktop člena, druhé zariadenie
  admina), ju správne odmietlo, ale zabudlo. Delta pull ju už neposlal, takže
  keď A grant urobilo znova, desktop člena priečinok nikdy neotvoril a nič mu
  to nepovedalo; stavový test to nevidel, lebo čítal obálky zo servera, nie
  z desktopu člena. Desktop teraz odmietnutú obálku na aktuálnom kľúči
  priečinka podrží tak, ako ju server poslal, a posúdi ju znova, keď ju log
  prijme (`LOG_REFUSED_ENVELOPES_META`, pravidlo je to isté `envelope_valid`);
  tombstone obálky alebo nový kľúč priečinka čakanie ukončí. Stavový test
  po ustálení kontroluje, že desktop člena drží obálku každého kľúča, ktorý mu
  log priznáva (`tests/test_r13_refused_envelope_waits_for_the_log.py`,
  mutant EH1).

- Chyba produktu vedľa toho (dôvernosť, opravená; našla ju sonda recenzie).
  Keď admin v tom istom okne člena odobral na B a A sa už nesynchronizovalo,
  odobratie nemalo čo prekľúčovať: log členovi prístup nepriznával a B jeho
  obálku nedržalo („re-keyed 0“). Server nechal obálku živú na aktuálnom
  kľúči priečinka a odobratý člen s kľúčom číta všetko, čo sa pod ním zapíše.
  B teraz vlastnú podržanú obálku (podpísanú účtom tohto zariadenia), ktorej
  člena log odobral, pri pulle posúdi znova a odovzdá ju prekľúčovaniu po
  odobratí (`_apply_envelope`, R16-N8: zadržané stiahnutie,
  `queue_revoked_holders`), ktoré obálku stiahne. Odobratie urobené na B si
  ten pull spraví samo a prekľúčuje hneď („re-keyed 1“). Ak člena odobral iný
  účet počas odovzdanej roly admina (jeho handover re-key kľúč priečinka
  vymenil), B obálku starého kľúča stiahne tiež
  (`tests/test_r13_refused_grant_of_a_removed_member.py`, mutanty EH2, EH3,
  EH4).

Zostáva otvorené (obmedzenie, nie chyba testu):

- Člen, ktorý ostáva aktívny. Od vrátenia kratšieho logu po push zariadenia,
  ktoré grant urobilo, drží server živú obálku aktuálneho kľúča priečinka,
  ku ktorému log členovi prístup nedáva. Žiadne zariadenie ju v tom okne
  nestiahne ani priečinok neprekľúčuje. Poctivé klienty ju odmietnu (desktop
  ju podrží a nepoužije); člen, ktorý kľúč stiahol, kým grant platil, si ho
  ponechá, a upravený klient si ho z obálky servera vyberie aj v okne. Ak sa
  zariadenie, ktoré grant urobilo, už nikdy nesynchronizuje, okno sa samo
  nezavrie. Dôvod, prečo to iné zariadenie admina nerieši samo: z obálky
  nevie, či grant ešte príde znova (vtedy by prekľúčovanie alebo stiahnutie
  vzalo členovi priečinok, ktorý mu admin dal), a grant sám znova urobiť
  nesmie, lebo úroveň prístupu v obálke nie je podpísaná a o prístupe
  rozhoduje len log (INV-1, INV-3). Cesty von pre admina na inom zariadení:
  zdieľať priečinok znova (grant sa zapíše do logu), alebo člena odobrať
  (odobratie teraz priečinok prekľúčuje a obálku stiahne). `sezam status` na
  takú obálku neupozorní; produkt nemá príkaz na zrušenie zdieľania jedného
  priečinka bez odobratia člena.
- Pri odobratom členovi trvá to isté okno od odobratia po najbližší pull
  a push ktoréhokoľvek zariadenia účtu, ktorý obálku podpísal (pri odobratí
  na takom zariadení sa zavrie hneď). Ak sa už nesynchronizuje žiadne
  zariadenie toho účtu, obálku nestiahne nikto. Keď rolu admina prevzal iný
  účet, jeho handover re-key vymení kľúče priečinkov, ktoré bývalý admin
  vytvoril, takže obálka potom patrí vyradenému kľúču (overené sondou
  s druhým adminom), ale na serveri ostane živá.
- Telefón odmietnutú obálku z pullu podľa kódu tiež zahodí
  (`teamLogRefusedPulls` v `mobile/lib/services/team_log_client.dart`; zistené
  čítaním, bez Flutteru v tomto kole neoverené behom ani neupravené). Člen
  s telefónom by ju dostal až plným resyncom. Web posudzuje uložené obálky pri
  každom použití a chybu nemá.

Nájdené pri tej istej sonde, keď kontrola žiadala, aby desktop člena kľúč aj
otvoril (na `959a2a1` to orákulum nevidí: obálky zo servera otvára každým
kľúčom, ktorý účet admina kedy mal): admin zdieľa priečinok zo zariadenia,
ktoré ešte neprevzalo rotáciu identity účtu urobenú inde („Local key epoch is
stale“, obálka ostane vo fronte). Po prevzatí kľúčov účtu ju zariadenie pošle
zapečatenú vyradeným kľúčom identity. Server ju prijme (log prístup dáva),
desktop člena ju drží, ale neotvorí („No authorized team envelope opens this
key“). Je to chyba prípadu d9-sa93 (obálka pod vyradenou identitou), ktorý sa
opravuje v tom istom kole zvlášť; s jeho zmenou sa oba programy (`sadk1`,
SecondAdminMachine; `tldk2`, TeamLogMachine) ustália a desktop člena kľúč
otvorí. Kontrola `_check_member_desktops` preto zatiaľ žiada len to, čo desktop
drží; po oprave d9-sa93 môže žiadať aj otvorenie.

Opravené v R13: `tl` „Atomic re-key batch conflict“ (bez `sezam
abandon-rekey`). Handover re-key zaradil do fronty priečinok, ktorému sa
zmenil vlastný kľúč, ale meno ostalo zapečatené kľúčom rodiča (rodič zmazaný
inde), vo verzii, ktorú má server. Pred pushom dostal kľúč rodiča v logu
nástupcu a meno sa zapečatilo znova v tej istej verzii; server dávku
odmietal pri každom pushi. Nová pečať teraz ide nad verziu servera
(`sync_rekey._reseal_under_successors`). Test:
`tests/test_r13_tl_reseal_new_version.py`.

Opravené v R13 (ďalšie body review 13 na `06c2adf`):

- Web po reseede odmietal zápisy do priečinka („folder waits for a re-key“).
  Server stratil re-key odobratého člena a desktop admina po full resync
  alebo `abandon-rekey` nemal ani obálky člena, ani frontu odobratí, z ktorých
  re-key zaraďoval. Push admina teraz zaradí každého odobratého člena, pri
  ktorom log nechá priečinok čakať na re-key a zariadenie má jeho aktuálny
  kľúč (`tests/test_r13_web_after_reseed_stale_folder.py`).
- Import neodoslaných zmien po rotácii identity overuje podpis aj staršími
  kľúčmi účtu z tímového logu (web, telefón; desktop podpisuje až pri pushi
  a jeho neodoslaná kópia je súbor trezora, podpis neoveruje).
- Export člena zahrnie zdieľané priečinky, inak odmietne; obnova servera
  vypíše stratené granty; limit hĺbky platí pre celý presúvaný podstrom.
- Odmietnutá schéma: GUI ju odlíši od zlého hesla, telefón má vlastnú
  obrazovku, web neradí mazať dáta stránky; server aj trezor rozpracovaný
  pádom pri vytváraní schémy sa dokončí. Upgrade postup je v
  `docs/EMERGENCY_KIT.md`; staršia záloha a trezor sa načítajú.
- Stavový test (bod 8): kontrola dešifrovania vynechá zariadenie za zmenou
  hesla účtu, kým ju neprevezme; kontrola zadržaných archívov vynechá
  priečinky zmazané na serveri. Replay recenzenta:
  `tests/property_programs.json` `*-r13-review-zz11-*`.

Ručný beh 48687804982 na `5daefb7`: stateful-deep 2 zlyhania (riadky sa
a tl), 321 prešlo; stateful-phone zelený; mutants 120 zo 121. SA73 prežil:
od R12-TL2 (`1f368f8`) rejoin člena m7 prevezme stav servera a m7 už nedrží
obálky m6, cez ktoré ho test zabíjal. Druhý test v
`tests/test_r12_former_admin_queues_no_revocation.py` ich vráti a SA73 zabije.

## Známe otvorené

Čo dnešný program ešte nevie, po jednej vete. Ako sa ktorá chyba našla a
opravila, je v správe commitu a v jeho teste. Čo z toho je útok a čo blokuje
vydanie, hovorí „Triedenie nálezov pre vydanie“ v
`docs/TECHNICKA_DOKUMENTACIA.md` (príloha D).

### Pri bežnom používaní

Odobratie člena a nový kľúč priečinka:

- Položka, ktorú sa po odobratí člena nepodarilo znova zapečatiť (poškodená
  alebo priveľká), ostane pod starým kľúčom priečinka; program ju pomenuje a
  nové zariadenie ju neukáže.
- Nevyriešený konflikt v priečinku zdrží jeho ďalšiu výmenu kľúča, kým ho
  nevyriešite (`sezam conflicts resolve`).
- Úpravu, ktorú odobratý člen uloží práve v okamihu svojho odobratia, prepíše
  staršie znenie.
- Čo odobratý člen napísal a žiadne zariadenie admina to predtým nestiahlo,
  admin neuvidí, alebo sa vráti staršie znenie.
- Čakajúce odobratie sa nedá vziať späť: `sezam abandon-rekey --queued` zruší len
  výmenu kľúča a člen sa odoberie s ďalším pushom.
- `sezam abandon-rekey` potichu zahodí aj neodoslané zvýšenie práva člena; zadajte
  znova `sezam grant-access USER_ID FOLDER_ID --write`. Ak priečinok na niektorom jeho
  zariadení potom chýba, znížte mu právo na čítanie a zvýšte ho ešte raz.
- Ak desktop odoberie bývalého admina a zanikne pred výmenou kľúčov, priečinky,
  ktorých kľúče nemá iné zariadenie admina, otvorí už len iný člen, ktorý ich má.
- Telefón kľúče priečinkov nemení a nepovie to: admin, ktorý má len telefón, musí
  po odobratí člena otvoriť stránku alebo desktop.
- Ak je v zmazanom podpriečinku živá položka, stránka výmenu kľúča opakuje pri
  každej synchronizácii; dokončí ju desktop.
- Stránka aj `sezam push` bez predošlého `sezam pull` najprv odosielajú: kým o
  odobratí člena nevedia, pošlú zmenu pod kľúčom, ktorý má aj on. Server ju
  neuloží a odíde znova pod novým; prečítal by ju, len keby mu ju server sám dal.
  Zvyčajne je to raz. Ak si však admin zároveň zmenil vlastné kľúče, stránka
  o odobratí nevie, kým nepotvrdíte jeho nový odtlačok, a pošle ju pri každej
  synchronizácii.
- Odobratý člen si ponechá, čo už otvoril, aj poslednú verziu položky zmazanej
  pred výmenou kľúča; príkaz, po ktorom by jeho zariadenie kľúče zabudlo, nie je.
- Priečinky, ktoré ako prvý zdieľal bývalý admin, vie premenovať len on, kým je
  členom; po jeho odobratí sa priečinok, ktorý mal priamo navrchu, na desktope
  premenovať ani presunúť nedá. Obsah je dostupný.
- Admin, ktorý má len telefón, nevidí priečinok, ktorý ostal v priečinku
  odobratého člena, kým sa neprihlási na stránke alebo desktope.

Konflikty a neodoslané zmeny:

- Keď server úpravu prijal, ale potvrdenie už neprišlo, a položku medzitým zmenil
  niekto iný (alebo dostal jej priečinok nový kľúč a písali ste ďalej), program sa
  opýta navyše; desktop aj na vlastné zmazanie, ktoré ste vzali späť z koša.
- Zmazanie, ktoré server prijal bez potvrdenia, odíde znova, aj keď položku medzitým
  vzal z koša niekto iný; ostane v koši.
- V koši ostatných leží posledný text, ktorý mali; čo ste pred zmazaním napísali a
  neodoslali, je len v koši vášho desktopu (z telefónu a stránky nikde).
- Text napísaný priamo v súkromnom priečinku, ktorý medzitým zdieľalo iné vaše
  zariadenie, si prečítajú aj jeho noví čitatelia (zdieľanie nechá priečinku jeho
  kľúč). Rovnako celý súkromný priečinok, ktorý ste priamo doň presunuli.
- Keď ste to isté zmazali vy aj niekto iný, je to, čo ste predtým napísali do položky,
  medzi jej staršími verziami; nový názov priečinka nie je nikde.
- Úpravu v priečinku, ktorý medzitým patrí iným čitateľom, program neodošle a
  pomenuje ju, až keď sa ju pokúsi odoslať. Odíde, keď položku na desktope alebo na
  stránke presuniete (na desktope aj do priečinka, v ktorom je); telefón presúvať
  nevie, text skopírujte do inej položky.
- Čakajúca výmena kľúča odošle aj úpravy a zmazania svojich položiek pod svojím
  kľúčom.
- „Ponechať moje zmeny“ na stránke platí naraz pre všetky konflikty a znenie zo
  servera, ktoré nahradí, neuloží.
- „Skúsiť znova“ na stránke sa zastaví na prvej zmene, ktorú server odmietne z iného
  dôvodu než pre konflikt alebo tímový denník; zmeny za ňou čakajú.
- Položka uložená na stránke do priečinka, ktorý vznikol bez spojenia, odíde až po
  „Skúsiť znova“.
- Po zmene hesla na inom zariadení sa stránka opýta na predošlé heslo; bez neho
  zmaže kľúče, ktoré si prehliadač uchoval, a odložené neodoslané zmeny neotvorí.
- Vzácne: keď sa v jednej karte stránky mení heslo a druhá karta práve ukladá ten
  istý kľúč, ostane uložený len jeden z tých dvoch záznamov.
- Desktop člena môže po úplnej resynchronizácii stále hlásiť jednu neodoslanú
  zmenu; ničomu neprekáža.
- Položka, ktorú úplná resynchronizácia zadržala, ukazuje neodoslané znenie z tohto
  zariadenia; telefón nemá obdobu príkazu `sezam pull --drop-held`.
- Po úplnej resynchronizácii si zariadenie nepamätá, ktorý kľúč nahradil starší
  kľúč súkromného priečinka; prípad, v ktorom by to vadilo, sa nenašiel.
- Po `sezam team-log forget-pin` neotvoria uložené kľúče predošlého tímu nič.

Presúvanie a zdieľanie:

- Podpriečinky, ktoré vznikli, kým bol priečinok súkromný, majú vlastný kľúč. Keď
  taký priečinok zdieľate, člen ich na desktope vidí s poznámkou „(does not open)“;
  stránka ukáže ich položky ako zašifrované, telefón ich neukáže. Zdieľajte mu každý
  z nich.
- Čo niekto vložil do priečinka, ktorý iný medzitým zmazal, ukazuje desktop navrchu.
  Stránka takú položku neukáže, telefón ju má medzi všetkými položkami, ale upraviť
  ju nedá. Na desktope ju presuňte, kam patrí.
- Keď jedno zariadenie presúva priečinok do tímového priečinka a stránka alebo
  telefón doň práve píše, nové zariadenia tú položku neukážu, alebo sa vráti do
  pôvodného priečinka.
- Položku, ktorá leží v inom priečinku, než ktorému patrí jej kľúč, treba najprv
  presunúť: desktop jej úpravu dovtedy neodošle, stránka ju neupraví ani nezmaže
  a telefón ju neukáže.
- Keď admin a člen premenujú ten istý podpriečinok, kým sa priečinok nad ním
  presúva, ostane názov od admina.
- Zmazanie, ktoré člen odošle, kým admin priečinok presúva, sa zruší; položku treba
  zmazať znova.
- Ak ste medzi úpravou a jej odoslaním prišli o právo zápisu, ostane konflikt;
  ukončí ho verzia zo servera.
- Vzácne: keď admin na stránke odoberie člena, ktorého položku iné zariadenie medzitým
  presunulo do ďalšieho tímového priečinka, stránka pošle staršie znenie; novšie je
  v histórii na desktope.
- Kópie, ktoré stránka po výmene kľúča odložila na návrat položiek, sú len v jednom
  prehliadači.
- Položku zdieľanú na úpravu v podpriečinku zdieľaného priečinka upraví člen len na
  desktope; stránka a telefón ju ukazujú iba na čítanie.
- Člen, ktorý sa zaregistroval na stránke, na nej navrchu nič nevytvorí, kým sa
  neprihlási aj na telefóne alebo desktope.
- Ak sa dve zariadenia nového účtu pripoja v tej istej chvíli, každé ukazuje
  priečinky len jedného z nich; nič sa nestratí.

Vlastný kľúč, ktorý sa neotvára (poškodený riadok alebo kópia pod iným heslom):

- Poškodený záznam súkromných kľúčov sa od zlého hesla rozoznať nedá; pomôže iné
  zariadenie, nové prihlásenie na server alebo uložená kópia trezoru
  (`sezam snapshot list`, `sezam snapshot restore NÁZOV`).
- Kým sa neotvára kľúč koreňa, na tom zariadení sa nedá založiť nový priečinok
  najvyššej úrovne; do existujúcich sa píše.
- Admin, ktorému sa neotvára kľúč tímového priečinka, nedostane nové vlastné kľúče,
  kým ho neotvorí; heslo si zmeniť môže a pri odobratí člena čaká na nový kľúč len
  tento priečinok.
- Uložené kópie spred zmeny hesla sa nezmažú, kým sa v trezore neotvára priečinok,
  položka alebo jej staršia verzia (kľúč denníka sa neráta); `sezam status`
  ich menuje a `sezam snapshot drop-old-passwords` ich zmaže.
- AI prístup skryje všetko pod priečinkom, ktorého AI pravidlo sa nedá prečítať.

### Po strate dát na serveri

Túto časť nahradí nový začiatok po strate (`tests/model/RULES.md`, časť 3).

Kto sa môže vrátiť a čo prečíta:

- Odobratie, ktoré pozná len jedno zariadenie admina, platí znova, až keď sa to
  zariadenie ozve: dovtedy sa odobratý člen môže vrátiť a čítať. Preto pred
  sprístupnením servera pripojte všetky zariadenia admina a tím dovtedy nemeňte.
- Ak sa tím medzitým zmenil, to zariadenie potrebuje `sezam pull --full-resync` a
  potom `sezam push`; telefón odobratie vráti až úplnou resynchronizáciou.
- Prihlásenie ukončené po vzniku zálohy platí po jej obnove znova, najviac hodinu.
- Odobratému členovi ostane kľúč priečinka zo strateného pridelenia, kým zariadenie,
  ktoré mu ho dalo, neurobí úplnú resynchronizáciu a push.
- Po obnove skontrolujte práva členov: iné zariadenie môže zopakovať stratené vyššie
  právo.

Čo môže chýbať:

- Položku člena, ktorú nemalo zariadenie, z ktorého sa server naplnil, návrat člena
  neodošle; ostane na jeho desktope alebo v súbore uloženom pred resynchronizáciou.
- Položka odobratého člena, ktorú nemá žiadne zariadenie admina, ostane odmietnutá a
  nikto ju nepomenuje.
- Môže sa vrátiť staršie znenie alebo zmazaná položka, ak novší stav poznal len server
  alebo odobratý člen; novšie znenie je v kópii uloženej pred resynchronizáciou.
- Čo člen zmazal medzi stratou a návratom druhého desktopu, v koši nebude; je v
  uloženej kópii.
- Položku, ktorú si odobratý člen po obnove presunul do vlastného priečinka, tam má
  ďalej.
- Po úplnej resynchronizácii môže položka z presunutého priečinka chýbať do ďalšej
  výmeny kľúča; na serveri je a neodoslané znenie je v uloženom súbore.
- Stránka nevráti priečinok, ktorý chýba zariadeniu, z ktorého sa server naplnil: jej
  prihlásenie vtedy skončí.
- Položky, ktoré na nový server poslal admin, patria jemu; člen, ktorý ich napísal,
  ich číta, ale nemení.
- Export vo formáte Bitwarden nemá miesto pre pravidlá pre AI agenta. Po jeho
  importe agent uvidí aj to, čo mu položka alebo priečinok predtým zakazovali;
  nastavte pravidlá znova. Export vo formáte CSV ich prenesie.

Čo na niečo čaká a ako to ukončiť:

- Zdieľaný priečinok, ktorý má už len člen, sa na server vráti, keď mu admin odovzdá
  rolu (`sezam team-log hand-over`) a dostane ju späť.
- Rovnako pri zálohe z času, keď bol adminom na chvíľu niekto iný: rolu mu treba
  odovzdať a vziať späť.
- Kým sa neozve zariadenie s novým kľúčom, stránka položky pod ním neukáže, desktop
  admina ich nepomenuje a stránka ani telefón nepovedia, na čo sa čaká.
- Nový desktop neotvorí starý kôš a históriu pod strateným kľúčom.
- Zariadenie, ktoré čaká na zmenu tímu, ktorú už nikto nezopakuje, pokračuje po
  `sezam team-log follow-server ODTLAČOK` (stránka a telefón: „Nasledovať denník
  servera“); odtlačok najprv overte s adminom.
- Prehliadač člena, ktorý medzitým prevzal obnovený server, neukáže nič, kým sa
  nevráti zariadenie autora stratenej zmeny alebo kým člen nezvolí „Nasledovať denník
  servera“.
- Odobratie, ktoré `sezam team-log queue` ukazuje ako odložené, treba urobiť znova.
- Vzácne: server stratí denník, desktop zopakuje svoje pridelenie a server sa potom
  obnoví zo zálohy. Desktop jeho denník odmieta („one this device withdrew“) a cestu von
  neponúkne.
- Ak `sezam pull` členovi po strate hlási rozpor pri položke, nahradí ju `sezam pull
  --full-resync`.
- Ak sa obnovou stratila zmena vlastných kľúčov, stránka a telefón čakajú na desktop,
  ktorý ju urobil; keď už nie je, treba nový prehliadač alebo novú inštaláciu.
- Zmena vlastných kľúčov na zariadení s kratším denníkom si najprv vypýta `sezam pull
  --full-resync`.
- Keď sa kľúč priečinka stratil a nemá ho žiadne zariadenie admina, pomôže `sezam
  abandon-rekey` a potom `sezam push`.
- Keď má nový admin len stránku, členovi, ktorý po obnove nedostal kľúč, ho nedá:
  treba sa prihlásiť na desktope, synchronizovať a spustiť `sezam grant-access USER_ID
  FOLDER_ID [--write]`. Rovnako pri členovi, ktorého medzitým odobrali a znova prijali.
- Člena prijatého znova bez priečinka môže výmena kľúča počítať za odobratého; treba
  ho odobrať a prijať ešte raz.
- Stránka člena, ktorého záloha nepozná, hlási len „nesprávne heslo“; člena, ktorý sa
  po schválení ani raz nesynchronizoval, treba odobrať a pozvať s novým trezorom.
- Server naplní znova len desktop. Tímový denník s viac než 1000 záznamami vráti tiež
  len desktop.

### Keď server klame

Kľúč ani obsah tým nikto nezíska, ak nie je uvedené inak.

- Jedna zlá odpoveď servera môže desktop prinútiť k úplnej resynchronizácii, alebo
  spôsobí, že „Ponechať moje zmeny“ pri jednej položke nič neurobí; vtedy pomôže
  verzia zo servera, vaša zmena sa predtým uloží do súboru.
- Server môže spomaliť synchronizáciu veľkého trezora.
- Keď server stránke pri prihlásení povie, že v trezore nič nie je, stránka vyrobí
  ďalší prázdny hlavný priečinok „Vault“; keď to hovorí stále, prihlásenie neskončí
  a priečinkov pribúda (`tests/test_page_told_it_has_nothing.py`). Nič sa nestratí.
- Člen, ktorý má stratený kľúč, môže so serverom dosiahnuť, že desktop žiada odobrať
  niekoho iného; sám nikoho neodoberie.
- Odobratý člen, ktorý kedysi viedol tím, môže so serverom dať presunúť priečinok;
  stratí sa jeho miesto a názov.
- Člen s právom zápisu môže so serverom podvrhnúť presun priečinka: kto z neho číta
  inde, o položky príde, kým admin na desktope priečinok nevráti (na stránke len
  položky po jednej).
- Pri takom presune môže člen podať vlastný obsah pod cudzou položkou, a ak pôvodný
  priečinok číta, aj jej pôvodný obsah svojim čitateľom; pôvodné znenie je v histórii
  (`sezam history`) na desktope, ktorý ju mal.
- Po podvrhnutom presune môže priečinok ostať prázdny na nesprávnom mieste a položka
  iného člena sa na novom zariadení neukáže, kým admin priečinok nevráti.
- Hlbokú vetvu priečinkov, ktorú server zavesil inam, vráti len zariadenie, ktoré z
  nej niečo malo; odobratie člena dobehne aj bez nej.
- Ak server odmieta výmenu kľúča pre kópiu, ktorú už nemá, pomôže `sezam
  abandon-rekey`, `sezam pull --full-resync` a odobratie člena znova.
