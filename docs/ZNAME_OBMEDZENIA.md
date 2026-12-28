# Známe obmedzenia

Pravidlo od RC1 (2026-12-03): vydanie blokuje len beh CI pri pushi
(`.github/workflows/tests.yml`, joby `commits`, `python`, `host`, `docker`,
`core`, `mobile`). Obsahuje aj deterministický krátky beh stavového testu
a uložené programy (`tests/property_programs.json`, `tests/property_seeds.txt`).

Dlhé náhodné behy (`stateful-deep`, `stateful-phone`, `mutants`) bežia v noci
a ručne len informačne. Workflow pri nich nezčervenie. Ich pády sa zapíšu sem.
Do opravy sa berie iba pád, ktorý sa týka bežného používania:

- jeden admin a členovia,
- pozvanie a odobratie člena,
- zdieľanie priečinka,
- rotácia kľúča alebo zmena hesla,
- sync medzi desktopom, webom a mobilom.

Ostatné pády zostávajú v tomto zozname.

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
   znova zaradí, čo zariadenie odoslalo a server stratil. Kópia uložená proti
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
| `test_sync_state_machine_folder_back_on_the_key_of_a_withdrawn_grant` (R16-Z SM24a), SecondAdminMachine | Zdieľaný priečinok zmaže iné zariadenie a GC jeho tombstone zozbiera; zariadenie, ktoré ho medzitým premenovalo, ho po plnom resyncu podľa (b) nevráti. Tímový denník ho však stále vedie: keď druhý admin potom odoberie člena, ktorý ho mal, re-key nemá čo prekľúčovať a odovzdanie roly admina hlási „1 team folder(s) wait for a re-key“. Do RC1 to blokovalo len automatické vrátenie priečinka. |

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
(`held_for_retired_key`), aj zmazania. Ak server tie zmazania zozbieral (GC po
`tombstone_gc_days`) skôr, než B poslalo rotáciu, nikto ich už znova nepošle a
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
  ostane. Testy: `tests/test_r13_i25_member_holds_a_collected_delete.py`,
  program
  `TeamLogMachine-r13-i25-member-holds-the-folder-whose-delete-was-collected`,
  mutanty CD1 až CD10. Telefón člena túto radu ešte nemá: hovorí ako predtým.
- Telefón člena si zoznam od 0 sám nevypýta (ako pri x2 nižšie), takže na
  zozbierané zmazanie upozorňuje pri každej synchronizácii, kým nedostane plný
  resync alebo sa nepripojí znova. Dáta má všetky a posiela ďalej.

Testy: `tests/test_r13_i19_held_delete_the_server_collected.py`, programy
`TeamLogMachine-r13-i19-held-delete-the-server-collected` a `...-after-a-sync`,
mutanty HD1 až HD8.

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
`tests/test_r13_x2_push_conflict_no_pull_explains.py`, program
`SecondAdminMachine-r13-x2-held-copy-behind-the-cursor` v
`tests/property_programs.json`.

Čo z x2 ostáva: telefón má rovnaký kurzor aj rovnaké zadržanie a túto opravu
nemá (`mobile/` sa v tomto kole nedal zostaviť); web začína každú reláciu
zoznamom od 0. Server, ktorý kópiu vynechá aj zo zoznamu od 0 alebo ďalej
podáva kópiu podpísanú vyradeným kľúčom, zariadenie nepresvedčí: zmena ostane
vo fronte, zadržanie s cestou von `--drop-held` platí ako doteraz a zoznam od 0
sa pre tú istú kópiu druhý raz nepýta. Zoznam od 0, ktorý končí pod kontrolným
bodom, lebo posledný commit, ktorý zariadenie videlo, bol tombstone a server ho
medzitým zozbieral (GC po `tombstone_gc_days`, bez jediného commitu odvtedy),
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

## Známe otvorené po R13 (review 14)

Ručný beh 48905873841 na `cac9fbf` (záverečné overenie R13, rovnaký
produktový kód ako koniec vetvy): stateful-deep našiel 4 protipríklady.
Každý zlyhá rovnako už na `06c2adf` (review 13), R13 ich teda nespôsobilo.
Všetky štyri sú opravené (sa2, tl-a, tl-b, tl-c, nižšie).

Štvrtý, sa2, je opravený (capability run 1106): m6 po dvoch reseedoch stratil
zdieľaný priečinok. Príčina nie je x1 (obálka na cudzom kľúči čakajúca vo
fronte), ale krok 4 obnovy: reseedovalo zariadenie B, ktorého log nemal
granty zariadenia A pre m6. Handover re-key dal nové kľúče priečinkov len
členom, ktorých menoval log na B, a plný resync na A prevzal stav servera.
Zoznam grantov na znovuzdieľanie (`lost_grants`, odporúčanie 6) vynechal
podpriečinok s vlastným kľúčom pod uvedeným priečinkom, hoci `sezam
grant-access` na priečinku nad ním zapečatí len jeho vlastný kľúč. Teraz je
taký podpriečinok v zozname a stavový test vykoná krok 4 podľa zoznamu, ktorý
plný resync vypíše (`tests/test_r13_lost_grants_listed.py`, program
`SecondAdminMachine-r13-sa2-reseed-subfolder-key` v
`tests/property_programs.json`).

tl-a je opravený (capability nález 1116; trieda x1, strata kľúča
priečinka), program
`TeamLogMachine-r13-tl-a-resync-keeps-log-named-key-during-key-change` v
`tests/property_programs.json`. Po odovzdaní roly admina m6 a späť vyrobilo B
(druhé zariadenie účtu A) nový kľúč priečinka; server sa vrátil na zálohu a
neskôr stratil tímový log. B prevzalo kľúče účtu (rotácia identity ide
znova, čaká zmena kľúča) a jeho plný resync zahodil kľúč priečinka, ktorý
server stratil: počas čakajúcej zmeny kľúča nepočítal žiaden kľúč B za
vlastný, takže kľúč menovaný logom neponechal. Vrátený log ten kľúč menoval,
nemalo ho žiadne zariadenie a re-key m6 na A aj B čakal navždy. Plný resync
teraz kľúč menovaný logom, ktorého kópiu server nemá, ponechá aj počas
čakajúcej zmeny kľúča (`sync_resync.py`). Sonda: kľúč bol v `deks` na B od
odovzdania roly a zmizol pri plnom resyncu B po prevzatí kľúčov.

tl-b a tl-c sú opravené (capability nález 1114), programy
`TeamLogMachine-r13-tl-b/tl-c-restore-rotation-rekey-lock` v
`tests/property_programs.json`. Rotácia identity A dorazila, A potom odobral
m6 a jeho re-key ostal neodoslaný; server sa vrátil na zálohu spred rotácie.
Prevzatie kľúčov účtu (rotácia ide znova) odmietlo, kým čakal re-key („push
first“), push potreboval prevzatie (`AccountLostOnServer`) a `abandon-rekey`
sa pýtal servera, ktorý poznal len staré kľúče: A bolo zamknuté. Prevzatie
teraz taký re-key zahodí (server ho mať nemôže, vznikol po rotácii, ktorú
server stratil) a m6 sa re-keyuje znova, keď rotácia dorazí.

Ručný beh 48915015061 na `e4c47a2` (druhé záverečné overenie R13) našiel
ďalšie 2 protipríklady. Oba zlyhajú rovnako už na `06c2adf`; ani jeden nie je
strata kľúča priečinka (trieda x1). Oba sú opravené (nižšie): sa3 bola chyba
produktu, tl4 chyba orákula.

sa3 (opravené, program
`SecondAdminMachine-r13-run48915015061-sa3-holds-of-a-lost-server-not-judged-again`):
admin dvakrát rotoval identitu a člen m6 nové kľúče admina ešte nepotvrdil.
Jeho desktop si preto všetko, čo admin podpísal, nechal bokom ako neoverené
kópie (`held_for_key_change`), medzi nimi aj stiahnutia starých obálok, ktoré
podpísal kľúč medzi oboma rotáciami. Server potom stratil databázu a admin ho
obnovil reseedom. Obnovený server tie objekty vôbec nemá (reseed posiela len
platné obálky) a nemá ani zoznamy, ktorými druhá rotácia ručila za podpisy
vyradeného kľúča. Rejoin m6 si kópie strateného servera ponechal; keď m6
nové kľúče admina potvrdil, kópie sa nedali overiť a ostali čakať navždy
(`held_for_retired_key`) na niečo, čo už nikto nepošle. Sonda ukázala to isté
v horšej podobe na zariadeniach admina: ak kópie podpísal člen, ktorého
obnovený server ešte nepozná, záverečný pull reseedu aj každý ďalší pull
skončil chybou „Pull rejected object“ a nepomohol ani plný resync.
Kópie, ktoré desktop takto drží bokom, existujú len preto, že rozdielový pull
ich už znova nepošle. Pull od kontrolného bodu 0 (po reseede, po rejoine, po
obnove uloženej kópie trezoru) dostane všetko, čo server drží, takže staré
kópie už znova neposudzuje; plný resync zahodí aj kópie čakajúce na zmenu
kľúča (kópie čakajúce pre vyradený kľúč zahadzoval už predtým). Čo server
drží, príde znova a posúdi sa nanovo; otázka na zmenený kľúč aj pripnuté kľúče
ostávajú (`pending_states.held_for_their_signer`, `sync_resync.full_resync`,
`tests/test_r13_sa3_rejoin_drops_lost_servers_holds.py`). Web (pull od nuly)
a telefón (plný resync, ktorým robí aj rejoin) držali po takom pulle len to,
čo server ešte posiela, už predtým; menil sa len desktop.
Ostáva obmedzenie, ktoré sonda našla popri tom: položku, ktorú člen zapísal
do zdieľaného priečinka a zariadenie admina, ktoré robí reseed, ju ešte
nestiahlo, rejoin člena znova nepošle. Ostane len na desktope člena, bez
čakajúceho stavu, a ostatní ju nevidia. Oprava sa ho dotýka v jednom bode:
kópiu takej položky, ktorú zariadenie admina držalo bokom ako neoverenú, pull
od nuly teraz zahodí tiež. Predtým sa na zariadení admina (nie na serveri)
mohla po rejoine člena a opakovanom reseede objaviť, ak ju podpísal aktuálny
kľúč člena. Ak rejoin člena skončí plným resyncom (server ukáže rozpor pri
kópiách, ktoré rotácia člena podpísala znova), položka nie je v žiadnom živom
trezore, len v súbore, ktorý rejoin vypíše (`saved_to`). Po obnove toho súboru
je na desktope člena čitateľná, no obnovená kópia hlási nedokončený reseed
a jej push končí konfliktmi „admin only“; na server ani k ostatným sa položka
nedostane. Tento prípad je samostatný a ostáva otvorený.

Ručný beh 48930588678 na `f4b58dd` (tretie záverečné overenie R13) našiel
v stateful-deep ďalšie 2 protipríklady (sa4, tl5). Oba zlyhali rovnako už na
`06c2adf` aj na `e4c47a2`; ani jeden nie je strata kľúča priečinka (trieda x1).
sa4, tl5 aj telefónny protipríklad toho istého behu sú opravené (nižšie).
Lokálny predvolený beh s telefónom na `f4b58dd` našiel ešte ph5 (zlyhal aj bez
telefónu a rovnako na `06c2adf` a `e4c47a2`); aj ten je opravený (nižšie).

## Opravené z ručného behu 48915015061 (R13, stateful-deep): tl4

„A holds a forged log record“ (TeamLogMachine). Chyba orákula, nie produktu.
Falšovanie „stolen admin key, second admin on the way“ podpíše ukradnutým
skutočným kľúčom admina záznam „admin menuje m6 adminom“ na vrchole logu
a vlastným kľúčom člena záznam „m6 odoberá adminovi rolu“. Server celú históriu
odmietne a nič z nej neuloží. Keď potom zariadenie admina poctivo odovzdá rolu
m6 na tom istom vrchole logu, podpíše tie isté bajty: záznam menuje, na čo
nadväzuje, a podpis Ed25519 je deterministický, takže ide o jeden záznam.
Sonda na oboch programoch: záznam na serveri podpísal produkt
(`team_log_local._indexed_team_log_records` pri `hand_over_admin`) kľúčom
admina, s tým istým telom a hashom ako záznam falšovateľa; pred odovzdaním
roly ho nedržal server ani žiadne zariadenie.

Orákulum bralo každý záznam, ktorý podpísal falšovateľ, za falšovaný, nech ho
držal ktokoľvek. Teraz stavový stroj sleduje, ktoré záznamy podpísal kód
zariadenia (`signed_by_a_device`), a záznam falšovateľa nepočíta za falšovaný
len vtedy, keď ho podpísalo aj zariadenie a jeho autor je podľa záznamov pred
ním adminom (`_forged_in`). Všetko ostatné, čo falšovateľ podpísal, je
falšované ďalej: druhý záznam tej istej histórie, aj prvý, kým ho nepodpíše
zariadenie admina. Programy
`TeamLogMachine-r13-tl4-handover-signs-the-record-a-forger-signed` (cesta
append) a `TeamLogMachine-r13-d10-handover-signs-the-record-a-forger-signed`
(cesta restore; k tomuto príkladu sa po opravách dostal predvolený
derandomizovaný beh na `959a2a1`),
`tests/test_r13_handover_signs_the_record_a_forger_signed.py`, mutanty FG1
(server prijme históriu s druhým adminom na ceste) a FG1o (orákulum, ktoré
počíta podpisy falšovateľa za podpisy zariadenia).

## Opravené z ručného behu 48930588678 (R13, stateful-phone a stateful-deep)

- „X written on P is gone everywhere“ (TeamLogMachine s telefónom, ph1/ph2):
  po zmene hesla na telefóne a rollbacku servera plný resync telefónu
  vynechal z exportu vlastné zmeny podpísané kľúčom účtu spred rotácie,
  takže sa stratili. Export aj import teraz berú všetky vlastné kľúče účtu
  (`vault_service.accountSigningKeys`); zlyhávalo rovnako na `06c2adf`
  (program `TeamLogMachine-r13-ph1-phone-export-before-rotation`).
- tl5 (TeamLogMachine, web): obnova zmien, ktoré web odložil po zmene hesla,
  zlyhala s „[object Object]“. Odložená úprava išla s novým kľúčom ako jedna
  atomická dávka; server ju odmietol pre konflikt verzie (409
  `atomic_batch_conflict`) a stránka odpoveď vyhodila surovo. Teraz takú úpravu
  nechá vo fronte ako konflikt (ponúkne „Použiť verziu servera“); zlyhávalo
  rovnako na `06c2adf` (program `TeamLogMachine-r13-tl5-restored-set-aside-atomic-conflict`).
- sa4 (SecondAdminMachine, „C: ... holds (True, 'Root', None), which no device
  ever wrote“): nové zariadenie C sa pripojilo, keď server stratil tímový log,
  ktorý kľúče účtu pripínajú. Pull pri pripojení bol odmietnutý, takže C ostal
  vlastný koreň z `Vault.create` (prázdny, nikdy neodoslaný). Po strate servera
  a reseede bol prvou synchronizáciou C plný resync. Ten dal značku koreňa
  koreňu účtu, ale vlastný koreň C nechal ako riadok aj s čakajúcim zápisom
  (pravidlo pre vlastný koreň člena tímu, SM81) a ukončil stav „pripojené, ešte
  nestiahnuté“. Ďalší push ho odoslal: server aj každé zariadenie účtu potom
  držali druhý priečinok najvyššej úrovne „Root“, ktorý nikto nevytvoril. Pod
  ním nikdy nič nebolo (značka sa presunie, len keď je vlastný koreň prázdny).
  Horší následok ukázala sonda: ak trezor C vznikol skôr než trezor účtu (jeho
  koreň má nižšie id), nové zariadenie si za koreň vzalo ten prázdny a strom
  účtu neukázalo vôbec. Plný resync teraz vlastný koreň, ktorý server nikdy
  nedržal, zahodí, keď značku dostane koreň zo servera, ktorý toto zariadenie
  otvorí, rovnako ako prevzatie koreňa pri pulle
  (`personal_root.drop_unsent_root`). Revízia opravy našla na tej istej ceste
  druhú chybu: plný resync dával značku prvému priečinku najvyššej úrovne,
  ktorý server poslal, nie tomu, ktorý zariadenie otvorí. Keď bol pred koreňom
  účtu na serveri vlastný priečinok člena tímu, značka padla naň, zariadenie
  neukázalo nič a neopravil to ani ďalší pull. Koreň teraz vyberá pull aj plný
  resync jedným pravidlom (`personal_root.served_root_to_adopt`: len koreň,
  ktorý kľúče zariadenia otvoria; najprv ten pod vlastným kľúčom účtu, potom
  ten cez obálku). Testy: `tests/test_r13_full_resync_drops_the_unsent_root.py`,
  program `SecondAdminMachine-r13-sa4-full-resync-drops-unsent-root`; zlyhávalo
  rovnako na `06c2adf`. Ostáva: účet, ktorému druhý „Root“ na server už odišiel
  (pred touto opravou), ho má ďalej; oprava ho neupratuje.

## Opravené: ph5, plný resync so zadržanou kópiou (R13)

„sync did not settle“ (TeamLogMachine, program
`TeamLogMachine-r13-ph5-resync-hold-gives-way-to-servers-copy`): A po rotácii
identity zmazalo priečinok (neodoslané) a počas plného resyncu A server podal
ďalšiu verziu položky E5 z neho, podpísanú vyradeným kľúčom A. Plný resync takú
kópiu zadrží (`held_for_retired_key`) a riadok položky nechá, ako je (#513).
Sonda v mieste zlyhania: na A je E5 zmazaná vo verzii 4 bez záznamu vo fronte,
server aj B a C ju majú živú vo verzii 3, na A nič nečaká. Príčiny boli tri:

- Riadok, ktorý resync nechal, bola neodoslaná práca zariadenia (vlastný
  tombstone o verziu vyššie). Front sa pri plnom resyncu vyprázdni (pravidlo
  (b)), takže ostala neodoslaná zmena bez záznamu vo fronte. Riadok bez
  záznamu vo fronte sa číta ako kópia servera, a tak skutočnú kópiu servera
  (o verziu nižšie) zariadenie odmietalo ako staršiu, a ďalšiu poctivú verziu
  s rovnakým číslom ako cudziu kópiu tej istej verzie (equivocation). Plný
  resync teraz taký riadok pomenuje (`unsent_left_by_full_resync`: kópia
  servera, na ktorej práca vznikla, a riadok, ako ostal) a overená kópia
  servera od tej verzie vyššie ho nahradí
  (`sync_resync._unsent_work_on_held`, `sync_apply._keeps_held_copy`). Staršia
  kópia než tá, na ktorej práca vznikla, je naďalej rollback a neprejde
  (INV-4). Neodoslaná práca je v kópii, ktorú plný resync uložil.
- `sezam pull --drop-held` zadržanú kópiu zabudol a nikto sa už nespýtal na
  kópiu, namiesto ktorej ju server podal: leží pod kontrolným bodom, ktorý
  plný resync (alebo pull) nastavil, a delta ju nepošle. Zariadenie, ktoré
  vtedy nemalo stiahnutú poslednú úpravu, tak ostalo na staršej verzii
  natrvalo (overené aj bez neodoslanej práce, po plnom resyncu aj po pulle).
  Pull po `--drop-held` teraz prečíta zoznam servera od nuly a vezme z neho
  len objekty, ktorých zadržanú kópiu používateľ zahodil; overujú sa ako
  všetko ostatné. Tú istú zahodenú kópiu znova nezadrží (R11-P1-5 platí:
  `--drop-held` je cesta von aj pri serveri, ktorý falzifikát podáva ďalej).
- Zmenu, ktorú používateľ urobil na takom ponechanom riadku (napríklad
  položku vrátil z koša), front zapísal ako zmenu kópie, ktorú server nikdy
  nedržal; server ju pri každom odoslaní odmietol („conflict“) a nebolo čo
  riešiť. Teraz odíde ako zmena kópie servera, na ktorej pôvodná práca
  vznikla (`sync_state._work_on_left_rows_takes_their_base`).

Testy: `tests/test_r13_resync_hold_gives_way_to_servers_copy.py` (položka aj
priečinok; mutanty PH5a až PH5f).

Ostáva obmedzenie: opravený je desktop. Telefón pri plnom resyncu tiež nechá
riadok zadržaného objektu, ako je (`sync_service.dart`), a cestu
`--drop-held` nemá; správanie telefónu s neodoslanou prácou na zadržanom
objekte nie je preverené (Flutter v tomto kole nebol k dispozícii). Web medzi
reláciami nič nedrží. Kým zadržanie trvá (nik ho nezahodil a server nepodal
overiteľnú kópiu), ukazuje desktop pri takom objekte ďalej svoju neodoslanú
prácu; `sezam status` zadržanie menuje.

## Opravené z ručného behu 48956113530 (R13, stateful-deep na `8100f92`)

Beh našiel 6 protipríkladov (sa0–sa3, tl0, tl1). Každý zlyhal rovnako už na
`06c2adf`. sa1 a tl0 opravil `321b276`; tl1 bola chyba testu (stavový stroj
čítal priečinok, ktorý odmietnuté vytvorenie nevyrobilo). Zvyšné tri:

- sa0 („sync did not settle“, SecondAdminMachine): zariadenie A presunulo
  priečinok pod tímový priečinok s vlastným kľúčom a prebalilo, čo v ňom
  držalo. Zariadenie B toho istého účtu presun stiahlo, ale priečinok si
  nechalo na pôvodnom kľúči. Položka, ktorú B v priečinku vytvorilo pred
  stiahnutím presunu, aj každá ďalšia ostali pod starým kľúčom a ostatné
  zariadenia ich odmietali („sealed with another folder's team key“): A ani
  nové zariadenie ich nikdy neukázali. Stiahnutý presun teraz dá podstromu
  kľúče cieľa rovnako ako na zariadení, ktoré presúvalo, a vlastné zápisy
  zariadenia, ktoré presúvajúci nemohol prebaliť, idú o verziu vyššie pod
  novým kľúčom (`personal_root.follow_pulled_move`,
  `tests/test_r13_pulled_move_takes_target_key.py`, program
  `SecondAdminMachine-r13-d8-sa0-pulled-move-takes-target-key`). Prebaľuje len
  zariadenie, ktoré položku zapísalo (dve zariadenia by si prebalením vyrobili
  konflikt verzií), a len ak mu tímový log v cieli dáva právo zápisu.
  Ostáva obmedzenie (známe otvorené): prebaľuje len desktop. Položku, ktorú
  v presúvanom priečinku zapísal web alebo telefón, kým bol presun na ceste,
  neprebalí nikto: zariadenia, ktoré ju stihli prevziať pred presunom, ju
  ukazujú ďalej, nové zariadenie a zariadenie po plnom resyncu nie (sonda
  s webom ako pisateľom: nové zariadenie položku neukázalo). To isté platí,
  ak sa desktop, ktorý položku zapísal, stratí po jej odoslaní a pred
  stiahnutím presunu. Položka ostáva na serveri pod starým kľúčom.
- sa2 (web odmietol vlastnú položku): stránka vytvorila priečinok pod tímovým
  priečinkom bez spojenia (ostal vo fronte). Položku v ňom potom odmietla pri
  každom pokuse („sealed with another folder's team key“), lebo pravidlo
  zápisu hľadalo tímový priečinok nad položkou len medzi priečinkami zo
  servera. Teraz ide aj cez priečinky čakajúce vo fronte
  (`app.js webTeamFolderAbove`, `webWriteState`,
  `tests/test_r13_web_item_in_queued_folder.py`, program
  `SecondAdminMachine-r13-d8-sa2-web-item-in-queued-folder`). Uloženie položky
  pošle len ju samu, takže ostane vo fronte s priečinkom, kým používateľ
  nestlačí „Skúsiť znova“.
- sa3 („lost without a conflict“): chyba testu, nie produktu. Odovzdanie roly
  admina pred odmietnutím stiahne a odošle zmeny; stavový stroj si to
  nezapísal, takže presun položky, ktorú zariadenie práve stiahlo, vyzeral ako
  zmena urobená bez znalosti jej vytvorenia (program
  `SecondAdminMachine-r13-d8-sa3-refused-handover-pulled`).

Predvolený (derandomizovaný) beh stavového stroja sa po týchto opravách dostal
k ďalšiemu príkladu (TeamLogMachine, zlyhá rovnako na `321b276`): „W: restore
set-aside changes sent objects into a folder that waits for a re-key“. Chyba
orákula, nie produktu: stránka obnovila dve odložené zmeny, tú v tímovom
priečinku čakajúcom na re-key podržala a tú mimo tímových priečinkov odoslala.
Orákulum bralo každý odoslaný objekt za odoslaný do čakajúceho priečinka; teraz
kontroluje priečinok každého odoslaného objektu (program
`TeamLogMachine-r13-d9-restore-sends-what-does-not-wait`,
`tests/test_r13_restore_sends_what_does_not_wait.py`, mutant WR1).

## Opravené z hĺbkového behu d9 (R13, na `959a2a1`): „The queued team changes were refused again and again“

sa91 (SecondAdminMachine; trieda x1: zariadenie sa po reseede servera už nikdy
nezosynchronizovalo). Každý push zariadenia C skončil hláškou „The queued team
changes were refused again and again; see 'sezam team-log queue'“ a za frontou
tímových zmien čakala rotácia identity aj každý zápis používateľa.

Server pritom nič neodmietol. Rotácia identity zariadenia C a jeho re-key dvoch
tímových priečinkov pristáli, potom server stratil databázu. Zariadenie A
(log bez týchto záznamov, starý kľúč účtu) server naplnilo znova a priečinky
re-keyovalo samo. C prevzalo log servera od miesta rozvetvenia, svoje dva
stratené záznamy `folder.key` zaradilo do fronty znova a rotáciu posiela znova
(log dovtedy menuje starý kľúč účtu). Tieto dve zmeny log už nikdy neprijme
(`folder_key_moved`: priečinok je na kľúči z re-key zariadenia A) a C ich
kľúče po plnom resyncu ani nedrží. Zostavenie záznamov ich na C odmietlo pri
každom pokuse, no nikto ich neodložil: kým log menuje iný kľúč účtu, než
zariadenie drží, front sa neposudzoval vôbec (R15, cieľ #429: podpísané novým
kľúčom by všetko padlo ako `bad_signature`). C však kľúč, ktorý log menuje,
drží (starý kľúč svojej čakajúcej rotácie) a záznamy ním aj podpisuje. Front sa
teraz posudzuje tým istým kľúčom, ktorým sa záznamy zostavujú
(`team_log_local._refused_team_changes`); čakať ostáva len vtedy, keď
zariadenie kľúč z logu nedrží (prevzatá rotácia, log ešte nestiahnutý). Zmeny
sa odložia („team-log queue“ ich ukáže, `sezam team-log retry` ich zahodí ako
nesplniteľné), push pokračuje, rotácia pristane a zápisy odídu
(`tests/test_r13_stale_team_change_while_rotation_waits.py`, program
`SecondAdminMachine-r13-d9-sa91-stale-requeued-rekey-while-rotation-waits`,
mutant TQ1). Netreba na to stratený server: stačí člen, ktorého zariadenie
s čakajúcou rotáciou zaradilo do logu bez spojenia a ktorého medzitým iné
zariadenie pridalo a odobralo (tak to robí test).

Týka sa len desktopu: web a telefón stratené zmeny po rozvetvení logu robia
znova hneď a odmietnuté odložia; front medzi synchronizáciami nedržia.

## Opravené z behu d9 (R13, stateful-deep na `959a2a1`): sa93

- sa93 („B: push raised ServerError 409 … envelope for a key the team log does
  not know“, SecondAdminMachine; trieda x1: zariadenie po strate tímového logu
  už nič neodoslalo). Server stratil tímový log. Zariadenie B admina, ktorého
  kópia logu bola kratšia, ju vrátilo na server. Čo menovali len stratené
  záznamy, na serveri ostalo: kľúč priečinka z re-key, ktorý urobilo A,
  a obálka člena na ňom. B oboje stiahlo, rotovalo identitu účtu a obálku pri
  tom zapečatilo znova. Server neprijme obálku na kľúči, ktorý jeho log
  nepozná, a odmietol celú atomickú dávku rotácie pri každom pushi
  (`team_log_envelope`; ak vrátený log nepozná ani priečinok, hláška znie
  „another account gets a key only with an access.set“). Netreba na to
  odovzdanie roly ani klamúci server: stačí zdieľanie alebo odobratie člena
  na jednom zariadení, strata logu a rotácia identity na druhom, ktoré má
  kratší log (`tests/test_r13_rotation_meets_a_key_the_log_lost.py`).
  Rotácia teraz takú obálku z dávky vynechá a nechá ju tak, ako ju drží
  server (`sync_own_keys._rotation_keeps_out_unlogged_keys`, pred každým
  odoslaním): log pre taký kľúč nemenuje žiadneho príjemcu. Stiahnuť ju
  nesmie; keď zariadenie so stratenými záznamami ich urobí znova, člen by
  o priečinok prišiel.
  S tým ide druhá oprava. Obálku zapečatenú pod identitou spred rotácie člen
  neotvorí („No authorized team envelope opens this key“), ak sa k nemu
  dostane až po rotácii: kľúč začne log menovať až potom (prípad vyššie),
  alebo zdieľanie vzniklo na zariadení bez spojenia, kým iné zariadenie účtu
  rotovalo identitu (zlyhávalo aj bez straty logu, rovnako na `959a2a1`).
  Desktop admina teraz pri pulle zapečatí aktuálny kľúč priečinka znova pre
  príjemcu z logu, pre ktorého má účet na tom kľúči len obálky, ktoré kľúče
  z logu neotvoria (`_seal_again_what_the_log_keys_do_not_open`). Program
  `SecondAdminMachine-r13-d9-sa93-rotation-after-lost-log-unlogged-key`,
  mutanty RU1 až RU3.
  Ostáva: (a) znova pečatí len desktop. Ak má admin len web alebo telefón,
  člen čaká na desktop admina alebo na ďalší re-key priečinka. (b) Ak stratený
  re-key prebalil položky, rotácia na zariadení s kratším logom si najprv
  vypýta plný resync (`key_vouchers_incomplete`: položku pod kľúčom, ktorý log
  nepozná, zariadenie neprevzalo a nevie sa za ňu zaručiť); po
  `sezam pull --full-resync` prejde. (c) Obálka na kľúči, ktorý log už nikdy
  nepomenuje (v sa93 priečinok medzitým prekľúčovalo samo B), ostane na
  serveri živá; nič aktuálne pod tým kľúčom zapečatené nie je.

## Opravené z náhodného hĺbkového behu d12 (R13, na `894d183`): jedna zlá odpoveď na push nie je rollback

d12-tl1 (TeamLogMachine): „The server went back (seen at commit_seq 17; this
device's checkpoint is 16)“ z `create_invitation`. Server zaklamal v jedinom
nepodpísanom poli jednej odpovede na push (`PushObjectResult.commit_seq`,
o 1000 viac). Desktop si po každom pushi zapamätá kotvu pre odhalenie
rollbacku: najvyššie `commit_seq` z odpovede a jej `commit_token`. Zariadenie B
si tak zapísalo kotvu (1017, skutočný token commitu 17), ktorú žiadny server
nedrží. Obe poctivé odpovede na pull v tom istom kroku preto vyzerali ako
server, ktorý sa vrátil späť („reissued“; druhá otázka z R11-P0-4 sa pýta na
tú istú kotvu), B si nastavilo príznak rollbacku a každý ďalší poctivý pull aj
push stál až do `sezam pull --full-resync`, ktorý neodoslanú prácu odloží do
súboru. To isté spraví zlý `commit_token` v odpovedi na push.

Kotva z odpovede na push si teraz drží pri sebe kotvu, ktorú nahradila,
a podpisy objektov, ktoré zariadenie odvtedy odoslalo, kým ju nepotvrdí pull.
Keď pull (dvakrát) takú kotvu vyhodnotí ako rollback, opýta sa servera na
kotvu spred pushu. Ak server ten commit stále drží tak, ako ho zariadenie
videlo, a v zozname posiela každý odvtedy odoslaný objekt presne tak, ako ho
zariadenie podpísalo, nestratil nič, čo zariadenie videlo alebo poslalo: zlá
bola odpoveď, pull pokračuje a jeho vlastná kotva nahradí tú z pushu
(`sync_state._anchor_push`, `_settle_push_anchor`). Všetko ostatné je rollback
ako doteraz: server, ktorý stratil push, jeho objekty neposiela, a server
vrátený pred posledný pull nedrží kotvu spred pushu, ani keď mu objekty niekto
vrátil (`tests/test_r13_push_answer_is_no_rollback.py`, program
`TeamLogMachine-r13-d12-tl1-wrong-push-answer-is-no-rollback`, mutanty PA1 až
PA1d).

Stavový stroj navyše nepoznal odmietnutie, ktoré je správne: zariadenie
s príznakom rollbacku, ktoré ešte nedrží tímový log, nikoho nepozve, kým
neurobí plný resync (založenie logu najprv pulluje). Pravidlo
`server_makes_up_a_member` to teraz berie ako stav „čaká na plný resync“
(`_waits_for_full_resync`; ustálenie plný resync spustí a padne, kým je
dlžný). Mutant PA2.

Ostáva:
- Push, ktorý niesol aj záznamy tímového logu alebo zmenu kľúčov (heslo,
  rotácia identity), sa takto nepreveruje: žiadny zoznam z pullu neukáže, či
  ich server drží. Zlá odpoveď na taký push si stále vypýta plný resync.
  Rovnako ak iné zariadenie medzitým prepísalo niektorý z odoslaných objektov
  novšou verziou (server ho už neposiela tak, ako bol podpísaný).
- Tá istá trieda na strane pullu ostáva otvorená: jedna odpoveď na pull so
  zlým `max_token` (kotva) alebo vyšším `max_commit_seq` (kurzor), ktorá
  priniesla niečo nové, zamkne zariadenie do plného resyncu rovnako
  (overené sondou na `894d183`). Kotva z pullu nemá čo krížovo overiť bez
  toho, aby si zariadenie pamätalo všetko, čo pull priniesol; register
  nepodpísaných polí to pri `PullResponse.max_token` uvádza ako prijaté.
- Týka sa len desktopu: web aj telefón berú kotvu iba z odpovede na pull.

## Hygiena stavového stroja (plán WP0, WP0b, R13): tldk1, tldk3, d9-sa92

Prípady sa teraz volajú podľa kroku, ktorý zlyhal: keď po zlyhanom kroku
zlyhá aj ustálenie v `teardown`, ohlási sa chyba kroku a chyba ustálenia je
pri nej ako poznámka (`property_seeds.keep_step_failure`). Predtým ju chyba
ustálenia prekryla (tldk3, d11-saq3 a d11-tlq1 mali meno podľa ustálenia).

- tldk3 (nie chyba produktu): server stratil tímový log a stránka poslala
  nový priečinok s jeho kľúčom ako jednu atomickú dávku; server ju celú
  odmietol (409 `atomic_batch_conflict`, kľúč s kódom `team_log_required`).
  Stránka oboje nechala vo fronte a jej Retry ich po návrate logu poslala,
  podpísané adminom. Stavový stroj to odmietnutie pozná (stránka musí
  odoslané nechať vo fronte) a zápis, ktorý stránka po odmietnutí drží vo
  fronte, počíta ako zápis W (mutant OW1, `tests/test_web_phantom_refused.py`,
  program `TeamLogMachine-r13-tldk3-...`). Ostáva: stránka ukáže „Atomic
  batch conflict“ namiesto pomenovaného čakania na log (plán WP8).
- tldk1 (nie chyba produktu): člena m10 admin odobral, keď server už stratil
  log a m10 bol na strane servera pridaný znova. Server m10 neprihlási, takže
  jeho desktop nikdy nestiahne záznam, ktorý ho odobral, a drží si staršiu
  kópiu logu, ktorá sa od serverovej rozchádza na zázname, čo server stratil.
  Ustálená kontrola logov takýto desktop vynechá a overí, že jeho strana
  rozchodu sú len záznamy, ktoré server stratil, že nedrží nič zo serverovej
  strany a že mu nič neponúka `rejoin` ani `forget-pin`
  (`_removed_member_holds_its_fork`, `tests/test_removed_member_device_refuses_fork.py`,
  mutant TLR1). Odmietnuté prihlásenie (`AccountLostOnServer`, na telefóne
  `AccountLostOnServerException`) teraz najprv hovorí o odobratí z tímu
  a jeho ceste von (export vlastných položiek, `sezam export`); `sezam
  server rejoin` už len pre server obnovený zo zálohy staršej ako účet.
  Zariadenie tieto dva prípady rozlíšiť nevie: server obe prihlásenia
  odmietne rovnako a podpísaný log sa k zariadeniu, ktoré sa neprihlási,
  nedostane. Rejoin odobratého účtu odmietne serverov log.
- d9-sa92: dávku pridelenia, ktorú server pri každom pushi odmieta („Atomic
  re-key batch conflict … 'sezam abandon-rekey'“), ustálenie stavového stroja
  zahodí tou cestou von, ktorú hláška menuje, keď ju push odmietne druhý raz,
  a overí, že log členovi stále dáva každý prístup, ktorý zahodená dávka
  niesla (`_check_the_abandon_dropped_no_access`, mutant AB1,
  `tests/test_settle_takes_the_named_way_out.py`). V tomto programe ho dáva
  skoršie pridelenie admina A na tej istej úrovni. Ostáva: `abandon-rekey`
  dávku pridelenia zahodí aj tam, kde by o prístup člen prišiel; ustálenie
  to teraz ohlási, oprava (pridelenie ako trvalý zámer) je plán WP7.

## Opravené: kľúč, ktorý zariadenie otvorilo, sa nestratí (R1, plán WP2; d11-saq2, sar2)

d11-saq2 a sar2 (SecondAdminMachine): „B: … cannot be decrypted (KeyError: DEK
not found …)“. Člen držal kľúč priečinka len cez archív, ktorý nechal re-key
(obálka k nemu odišla), alebo cez obálku k identite, ktorú zariadenie pri
prevzatí rotovaných kľúčov vymenilo. Server sa potom vrátil alebo bol znova
naplnený bez toho archívu či starého kľúča a plný resync zariadenia zmazal
riadky zrkadla (`deks`, `dek_archive`, `access_envelopes`), cez ktoré sa kľúč
otváral. Kľúč nemalo už žiadne zariadenie a s ním zmizla aj história položiek
zapečatená pod ním (`entry_history … dek_id NOT IN deks`).

Každý kľúč, ktorý zariadenie otvorí pod autoritou denníka, sa teraz drží
v tabuľke `key_store` (schéma 4, `src/sezam/vault/key_store.py`), zabalený pod
KEK a bez cudzích kľúčov k zrkadlu. Nič ju nemaže: spúšťače odmietnu DELETE,
INSERT OR REPLACE aj upsert, a bajty, KEK aj väzbu kľúča (genesis, priečinok,
autor záznamu `folder.key`) mení len prebalenie v tom istom spojení (review
C4). Plní sa len na zapisovacích cestách: pri vytvorení kľúča, pri prijatí
(pred zmazaním vlastnej obálky alebo prepisom obalu), na konci každého pullu
a plného resyncu a na začiatku každej transakcie, ktorá zrkadlo prerezáva
alebo mení KEK či identitu (plný resync, abandon-rekey, prevzatie KEK účtu,
rebind identity, reseed, zloženie osobného koreňa, zmena hesla, org recovery,
forget-pin). `unlock_dek` ho použije až ako poslednú možnosť po kontrole
autority a po zrkadle; či riadok smie otvoriť, rozhoduje jadro
(`held_key_use`) podľa potvrdeného denníka a väzby, pod ktorou bol kľúč
uložený. Pečatí sa stále len kľúčom, ktorý denník menuje ako aktuálny.
Testy `tests/test_key_store_*.py`,
`tests/test_removed_member_cannot_write_with_kept_key.py`, invariant
`no_device_loses_key_material`, mutanty KR1 až KR10.

Ostáva:
- Telefón kľúče stále skladá len zo zrkadla (plán WP10): x1 trieda „kľúč
  zmazaný s riadkom zrkadla“ je zavretá na desktope a na webe (plán WP8,
  nižšie). Operácia jadra `held_key_use` a vektory
  `tests/vectors/key_store.json` sú pripravené.
- Web kľúče stále skladá len zo zrkadla (plán WP8). Telefón má vlastné
  úložisko od WP10 (nižšie). Operácia jadra `held_key_use` a vektory
  `tests/vectors/key_store.json` sú pripravené aj pre web.
- Po forget-pin alebo novom založení tímu po `left_earlier_log` sú uložené
  tímové kľúče viazané na starý genesis a nič neotvoria (rozhodnutie D4:
  núdzová akcia INV-8, nová väzba sa nerobí automaticky).
- Dva rôzne kľúče pod jedným id: novší sa uloží do karantény, ak denník
  menuje záznam toho staršieho; ak nemenuje ani jeden, oba ostanú neaktívne,
  id čaká ako `key_conflict` (možný útok) a pri každej zmene denníka sa
  posúdi znova: otvorí sa len riadok, ktorého záznam denník menuje, a len
  ak je jediný.
- Ukladanie na začiatku deštruktívnych transakcií (reseed, abandon-rekey,
  zloženie osobného koreňa) nemá vlastný test straty: pri úplnom úložisku
  je bez účinku a scenár, v ktorom by bez neho kľúč zanikol, sa v testoch
  reseedu a rejoinu (14 súborov, všetky ukladania vypnuté) nenašiel. Ostáva
  ako poistka pre neúplné úložisko; pre plný resync taký test je.
  Starší riadok sa do karantény nikdy nedáva (review C7). Rozhodnutie bez
  heuristiky dá až záväzok kľúča vo `folder.key` (plán, bod 9.5).
- Odstránený člen si kľúče, ktoré otvoril, ponechá (D3); príkaz na ich
  výslovné zabudnutie (`sezam keys forget`) zatiaľ nie je.
- Sezam verzie 3 trezor verzie 4 odmietne; povýšenie 3 → 4 pridá len tabuľku
  a spúšťače, pod výhradným zámkom používania, a pri prvom odomknutí doplní
  kľúče aj z uložených kópií (`*-unsent-before-full-resync.db`, snímky), ktoré
  číta len cez dočasnú kópiu.

## Reseed a rejoin nevrátia odobratú autoritu (R13 reseed-authority)

### Odvolaný token (d13-tle1)

d13-tle1 (TeamLogMachine): „W: edit entry … failed: Stale key epoch“. Zmena
kľúča odvolala token stránky (`users.token_epoch` sa zvýšil). Server stratil
databázu, zariadenie ho znova naplnilo (`sezam server reseed`) a riadok účtu
vznikol s `token_epoch` 0; prehraný denník ho zvýšil len raz, takže odvolaný
token stránky znova sedel na epochu a server ho prijal (čítanie šifrovaných
dát účtu; zápis potrebuje podpisový kľúč účtu). Rovnako rejoin člena po obnove
zo zálohy a token odhlásený pred stratou (`revoked_tokens` zmizli s databázou).

Server teraz odmietne token vydaný pred vznikom riadku účtu (`iatm` <
`users.created_at`, 401 `token_revoked`); nové prihlásenie funguje. Test
`tests/test_r13_token_from_before_the_account.py`, mutanty TE1, TE2; programy
`TeamLogMachine-r13-d13-tle1-*` (stránka teraz končí reláciu menom, 401).

Stavový stroj (R13 set-aside-check): po tom 401 stránka pri prihlásení novým
heslom odloží svoju frontu zapečatenú starým KEK (D2, záznam `stale_kek:`).
Keď sa pri tom istom prihlásení opýta na obnovený server a používateľ to
prijme, editácia nie je vo fronte ani v stiahnutom súbore (ten záznam pod
iným KEK obsahovať nevie), ale v odloženom zázname; cesta von je obnova
odložených zmien predchádzajúcim heslom (banner, `restore_set_aside`), ktorá
ju odošle. Orákulum ju z kontroly stiahnutého súboru vynechá, len keď ju
odložený záznam naozaj drží (záznam otvorí, príznak nestačí;
`_web_held_set_aside`), a sleduje ju ďalej: na serveri, znova vo fronte alebo
stále v zázname, inak chyba (`_check_web_set_aside_held`, po každom kroku aj
v settle, ktorý obnovu vykoná). Zápis, ktorého objekt stiahnutý súbor drží,
sa nevynechá (je exportovaný ako predtým). Keď je zápis znova vo fronte
(podľa id objektu), sleduje ho ďalej bežná kontrola fronty a na konci
`_check_nothing_lost`. Test `tests/test_r13_web_set_aside_held_not_lost.py`
(aj cesta, kde sa prijatie a obnova stanú v kroku programu `web_reload`, nie
v settle: stratu nahlási kontrola po kroku), mutanty SA1–SA6. Desktop
(`_check_saved_copy`) ani telefón (`_check_phone_export`) takú odloženú
kópiu zmien objektov nemajú (desktop pri zmene hesla prebalí kľúče v tej istej
transakcii, telefón odkladá len tímové zmeny), takže ich kontrola sa nemení.

Ostáva:
- Obnova zo zálohy riadky, ktoré záloha má, nezakladá znova: token odvolaný
  po zálohe (zmena kľúča, odhlásenie) platí do svojej expirácie, najviac 1 h
  (kľúč JWT je viazaný na id databázy, ktoré záloha zachová; review 7c10379).
  Obnovenie predĺžiť nevie (refresh žiada podpis kľúčom účtu).
- Opravené (web, triáž d13-tle1): stránka na 409 `stale_key_epoch` pri
  zápise (uloženie, Retry, re-key dávka odobratia člena) ukazovala surový
  text servera a Retry ho opakoval naveky. Teraz reláciu ukončí tak ako pull,
  ktorý vidí novšiu epochu (`error.key_epoch_changed`, `endSessionIfKeyEpochStale`):
  front (aj žurnál re-key) ostane v IndexedDB a po novom prihlásení (pri zmene
  hesla po obnove odložených zmien starým heslom) odíde. Test
  `tests/test_r13_web_stale_key_epoch.py`, mutanty KE1 až KE3. Reseed ani
  rejoin to už nevyvolajú, obnova zo zálohy áno. Obálky kľúčov pre člena,
  ktorý zmenil identitu (`sealToRotatedMembers`), túto mapu nemajú:
  ich chybu stránka zapíše a skúsi ich pri ďalšej synchronizácii, ktorej pull
  novšiu epochu uvidí a reláciu ukončí.
- Stavový stroj pri strate databázy kľúč JWT neviaže na novú databázu (server
  v produkcii pri štarte áno: všetky staré tokeny po reseede neplatia už od
  review 7c10379); kontrola `created_at` dáva stroju to isté správanie pre
  znova založené účty.

### Reseed zo zariadenia, ktoré je pozadu (d13-sae1)

d13-sae1 (SecondAdminMachine; triáž a jej overenie, „mimo rozsahu, pre
operátora“): adminovo zariadenie B odobralo člena m6 (odobratie server prijal)
a m7 (odobratie prijal, re-key čakal). Server stratil databázu a adminovo
zariadenie A, ktoré odobratia nikdy nestiahlo, ho znova naplnilo zo svojho
staršieho denníka. Krok 3 postupu (`sezam pull --full-resync`) na B zariadenie
odmietlo pre čakajúci re-key ešte pred prvou požiadavkou na server, takže B
záznamy, ktoré server stratil, nevrátilo. m6 a m7 sa vrátili ako členovia
(`sezam server rejoin`), A (poctivo, zo starého denníka) dalo m6 zápis do
priečinka a m6 prečítal, čo C do neho zapísalo po odobratí. Nejde o falšovanie
ani obídenie pravidla, ale o odobratie, ktoré strata servera vrátila.

Vrátenie stratených záznamov denníka je pravidlo INV-7 už dnes
(`_put_back_lost_team_log`: pull a push, keď stretnú server, ktorý sa vrátil,
a full resync); len na server, ktorého denník je prefixom kópie zariadenia
(rovnaký genesis, rovnaký hash na hlave servera), a server ich berie tými
istými pravidlami ako každý restore. Opravené: odmietnutý full resync
(`sezam pull --full-resync` aj `SyncClient.full_resync`) stratené záznamy
najprv vráti a až potom ohlási, prečo je odmietnutý
(`src/sezam/vault/log_put_back.py`). Rejoin odobratých členov server potom
odmietne a člen, ktorý sa vrátil skôr, je pri vrátení odobratia znova
odvolaný (stav `revoked`, nový `token_epoch`, jeho relácie končia). Test
`tests/test_r13_stale_reseeder_keeps_removals.py`, mutanty PB1 až PB3.
Zariadenie, ktoré odobratie drží, členovi nič nezapečatí: jeho stav ho menuje
odobratým, a po prevzatí rozvetveného denníka (nižšie) ide jeho odobratie
znova von s re-key skôr, než by mu niečo zapečatilo (test overuje, že počas
celej cesty von nevznikne nová obálka).

Ostáva (rozhodnutie operátora; produkt to sám uzavrieť nevie, server ani
reseedujúce zariadenie o odobratí, ktoré drží len iné zariadenie, nevedia):

- **Okno 1.** Od reseedu zo zariadenia, ktorého potvrdený denník nemá
  odobratie, ktoré drží iné adminovo zariadenie X, až po prvý kontakt X so
  serverom (pull, push alebo aj odmietnutý `sezam pull --full-resync`).
  V tom okne sa odobratý člen môže vrátiť (`sezam server rejoin`), prihlásiť
  sa a stiahnuť všetko, k čomu mu starý denník dáva prístup, vrátane toho, čo
  sa v okne zapíše pod kľúčmi, ktoré drží; admin so starým denníkom mu môže
  dať ďalší prístup (nové obálky). Čo si stiahol, si ponechá (D3).
- **Okno 2.** Ak v okne 1 admin so starým denníkom zmenil tím na obnovenom
  serveri (pridelenie, nový člen, re-key), denník servera sa od kópie X
  rozvetví. Pull a push X potom len hlásia „The server went back…“ a nič
  nevrátia (vrátenie ide len na prefix; pravidlo D1 nič automaticky
  neposiela). Odobratie sa vráti až plným resyncom X (pri čakajúcom re-key
  najprv `sezam abandon-rekey`, ktorý odmietnutie menuje), ktorý prevezme
  denník servera a stratené odobratia zaradí znova, a nasledujúcim
  `sezam push`, ktorý ich pošle s re-key priečinkov (člen je odvolaný,
  obálka stiahnutá, nové zápisy pod novým kľúčom). Okno trvá do toho pushu.
- Operátor: reseed len zo zariadenia s najnovším denníkom; pred
  sprístupnením obnoveného servera pripojiť každé ďalšie adminovo
  zariadenie a spustiť na ňom krok 3 (aj keď ho odmietne); do vtedy
  nemeniť tím. Odobratý člen (útočník) na poradie nečaká, takže poradie
  krokov 2 a 3 v hláške chráni len poctivých členov.
- Na rozhodnutie operátora: (a) „karanténa reseedu“ – obnovený server
  odmietne rejoin a zmeny tímu, kým admin nepotvrdí, že sa pripojili všetky
  jeho zariadenia; (b) automatické prevzatie rozvetveného denníka a znovu
  odoslanie vlastných odobratí už pri pulle (zmierňuje okno 2, ale je to
  automatické konanie po rollbacku, ktoré D1 vylučuje).
- Oprava je na desktope (adminove zariadenie s čakajúcim re-key je desktop
  v stavovom stroji). Vrátenie stratených záznamov drží sync zámok trezoru po
  celý čas (INV-6, R16-M3/R17-L), aj keď ho volá `sezam pull --full-resync`
  mimo `SyncClient.full_resync` (review 1 balíka, B1; test
  `test_the_cli_refusal_puts_back_the_log_under_the_sync_lock`, mutant PB4).
  Trezor, ktorý práve synchronizuje iný proces, vrátenie odloží (zapíše sa
  do logu) a odmietnutie sa ohlási ako predtým.
- **Mobil drží okno 1 dlhšie.** Pull telefónu skončí na otázke rollbacku
  (`FullResyncRequiredException`, `sync_service.dart` `_pull`) skôr, než
  synchronizuje tímový denník, a push pri zapamätanom rollbacku ide cez ten
  istý pull. Telefón, ktorý drží adminom podpísané odobratie v potvrdenom
  denníku (sám ho napísať nevie, vrátiť ho áno), preto okno 1 uzavrie až
  svojím plným resyncom (`SyncService.fullResync`), nie prvým kontaktom so
  serverom. Bolo to tak aj pred týmto balíkom; parita s desktopom je
  samostatný balík. Web vracia denník pri každej synchronizácii denníka
  (`syncWebTeamLog`); jeho poradie voči otázke rollbacku tento balík
  nesledoval.
- **Obnova zo zálohy staršej ako odobratie.** Okná 1 a 2 platia rovnako, keď
  operátor obnoví server zo zálohy staršej ako odobratie, ktoré drží len
  zariadenie X: obnovený server má účet odobratého člena znova aktívny a jeho
  odobratie nemá. Obnova (na rozdiel od kroku 3 reseedu) žiadny kontakt
  zariadení nevynúti, takže okno 1 trvá do prvého pullu alebo pushu X.
  Pôvodné programy d13-sae1 stavový stroj po tejto oprave už nedosiahne
  (odmietnutý full resync B odobratia vráti), preto sú pripnuté znova ako
  `SecondAdminMachine-r13-d13-sae1-…-v2` (`tests/property_programs.json`):
  B odobral m6, server bol obnovený zo zálohy staršej ako odobratie, A (bez
  odobratia) dalo m6 zápis do F1, B sa s obnoveným serverom nespojil, server
  stratil databázu a B ho naplnil zo svojho denníka. Kópia, ktorú uložil full
  resync C, drží zápis, ktorý inak drží už len m6 (bez účtu na novom serveri,
  jeho denník sa rozvetvil), a jej obnova ho vráti jedným krokom
  (`tests/test_r13_d13_sae1_saved_copy_holds_it.py`).
- **Otvorený nález (bezpečnosť; neopravený, čaká na rozhodnutie operátora):
  člen, ktorého log servera odobral, drží aktuálny kľúč priečinka.** V
  programoch `…-v2` drží m6 na konci aktuálny kľúč F1 z pridelenia zápisu
  od A, hoci ho log servera odobral (účet na serveri nie je, stav None,
  žiadna živá obálka na serveri). Poradie: B odobralo m6 v kroku 2, keď m6
  ešte nemal žiadny priečinok, takže to odobratie nič nepre-kľúčovalo
  („re-keyed 0“); operátor potom obnovil server zo zálohy staršej ako
  odobratie a A tam dalo m6 zápis do F1; server stratil databázu a B ho
  naplnilo zo svojho denníka, ktorý odobratie má, pridelenie nie. F1 po
  pridelení nikto nepre-kľúčoval; full resync A stratené pridelenie len
  vypíše. Živé objekty F1 (v kratšom programe 3: F2, E3, E4; v dlhšom 4) aj
  každý ďalší zápis do F1 sú pod kľúčom, ktorý m6 drží. Je to stav, ktorý
  stavový stroj pre odvolaného člena odmieta („revoked member … holds the key
  of live objects“); `_check_members` ho tu nevidí len preto, že túto
  kontrolu spúšťa iba pre stav `revoked`, nie pre stav None. Pôvodné
  programy d13-sae1 (na `551928c`) taký stav nemali: m6 ani m7 na konci
  nedržali kľúč žiadneho živého objektu. Sleduje ho
  `test_no_member_the_log_removed_holds_the_key_of_a_live_object`
  (`xfail(strict=True)`) v `tests/test_r13_d13_sae1_saved_copy_holds_it.py`;
  oprava (napr. re-key priečinka, ku ktorému dalo kľúč odobratému členovi
  pridelenie, ktoré server stratil, a kontrola v `_check_members` aj pre stav
  None) je samostatný balík po rozhodnutí operátora.
## Opravené: čo obnovený server drží pod nahradeným kľúčom, sa zapečatí znova (plán WP3; d12-sa1)

d12-sa1 („sync did not settle in 6 rounds“, SecondAdminMachine; trieda x1:
obsah tímového priečinka po obnove servera neviditeľný na každom zariadení
okrem jedného). Stav `lone_admin_without_recovery` v hláške je len
upozornenie a platí od prvého kroku. Server sa vrátil do zálohy spred
odovzdania roly admina členovi a späť (každá strana prekľúčuje každý tímový
priečinok). Zariadenia vrátili denník, ktorý re-key ďalej menuje, no kópie na
serveri sú zapečatené prvým kľúčom a každý klient ich odmietne ako starú
generáciu. Desktop vlastníka ich v plnom resyncu prevzal, aby ich zapečatil
znova, ale kandidátov bral zo zrkadla a dôkaz o re-key z archívu
(`dek_archive`); oboje plný resync zahodil, takže sa nezapečatilo nič.
Kandidátom je teraz položka, ktorej hlavičkový kľúč potvrdený denník menuje
ako staršiu generáciu priečinka; cieľ určí jadro (`reseal_targets`) s
denníkom (`src/sezam/vault/reseal_plan.py`). Pravidlá, kto pečatí znova,
ostali (review C13); vlastníkom tímového priečinka, ktorý dokončí aj cudziu
živú položku, je admin podľa denníka. Člen, ktorého kľúč z času, keď bol
dočasným adminom, denník menuje ako aktuálny, vlastníkom nie je, hoci ten
kľúč obaľuje jeho KEK: adminovu položku znova nezapečatí (server by ju
odmietal pri každom pushi, pri práve na čítanie vôbec nesmie zapisovať;
revízia 1 B1, mutant RL11). Z náhrobkov sa znova zapečatí len vlastné neodoslané
zmazanie tohto zariadenia a len s aktuálnym kľúčom priečinka (inak by
odišlo pod kľúčom, ktorý má odobratý člen; tým sa opravil aj známy otvorený
program `TeamLogMachine-r12-run48687804982-tl`). Ak priečinok, v ktorom
zmazané teraz je, preň kľúč nemá (iné zariadenie ho presunulo do iného
tímového priečinka), zapečatí sa najnovším kľúčom vlastného priečinka, ktorý
zariadenie otvorí (`vault/misplaced.py` `newest_held`, edit-vs-move). Zmazanie, ktoré server už
drží, ostáva pod svojím kľúčom (R18-H3; `key_store` ho drží): znova
zapečatené by bolo novým zápisom, ktorý v ustálení prebil obnovenie
priečinka na inom zariadení (pripnutý `TeamLogMachine@66`). Druhé zariadenie, ktoré tú
istú kópiu zapečatilo rovnako, jej ustúpi (bez konfliktu na ručné
riešenie); úprava navrchu ostáva konfliktom. Testy
`tests/test_reseal_after_archive_pruned.py`,
`tests/test_reseal_ownership_rules.py`, programy
`SecondAdminMachine-r13-d12-sa1-restore-before-handover-rekeys-owner-reseals`
a `SecondAdminMachine-r13-d12-sa1-min-backup-handover-restore`, mutanty RL1
až RL11, GW1, GW2. Držanie vlastnej obálky, ktorú stiahnutý náhrobok
odoberá, kým sú ňou zapečatené vlastné položky (`hold_own_envelope`, R17
#501), sa odstránilo aj s mutantom R15 (revízia 1 B2): kľúč drží `key_store`
(R1, uloží ho pri prijatí náhrobku, skôr než obálka zmizne) a neodoslané
zmazanie sa zapečatí znova aktuálnym kľúčom. Mutant R15 prežil už na
`3d157e3` všetky testy okrem priameho tvrdenia o metadátach
`held_own_envelopes`; obálky, ktoré podržala staršia verzia, sa uvoľnia ako
doteraz.

Z revízie 1 (prenesené zo súrodenca lone-admin, trieda x1): kľúč priečinka,
ktorý vyrobil dočasný admin a obnova servera ho vzala. Rola admina išla
členovi a späť; člen ako admin priečinok prekľúčoval a denník menuje jeho
kľúč ako aktuálny. Server sa vrátil do zálohy spred odovzdania a zariadenia
vrátili denník. Zariadenie člena si kľúč ponechalo, ale člen neposiela kľúč
priečinka ani obálku: server oboje odmietal pri každom pushi navždy
(„invalid personal DEK metadata“, „target_user_id is admin only“). Admin ten
kľúč nikdy nedržal. Do priečinka potom nikto nič nový nezapísal: adminov
zápis server odmietol („sealed with an old key generation“), členov („sealed
with a key this push may not add“), a žiadny čakajúci stav nemenoval
východisko. Teraz push admina (`push_with_queued_revocations`, ako `sezam
push` a GUI) zistí, že kľúč je stratený (nedrží ho a server nedrží žiadny
objekt toho kľúča: `/api/objects/held`), a ďalší kľúč priečinka vyrobí
z generácie, ktorú drží, teda z tej, ktorou sú zapečatené kópie servera
(`src/sezam/vault/lost_log_key.py`, re-key po odovzdaní roly; záznam
`folder.key` menuje ako nahradený aktuálny kľúč denníka, ako pravidlá denníka
žiadajú: `log_prev` v dávke). Je to bežná atomická dávka postavená na
kópiách, ktoré admin drží; server, ktorý drží novšie, ju odmietne ako každú
inú. Zariadenie dočasného admina prestane posielať odmietnutý kľúč a jeho
obálky, až keď ho denník menuje ako staršiu generáciu (samotný riadok kľúča
zahodí, len ak naň tu nič neodkazuje; materiál ostáva v `key_store`). Testy
`tests/test_r13_folder_key_lost_with_a_former_admin.py`, mutanty LK1 až LK5.

Ostáva:
- Rodokmeň kľúčov mimo denníka (review C12): osobné kľúče, zložené kľúče a
  kľúč osobného koreňa sa za nahradené stále uznajú len podľa archívu
  (`successor_of`, `_is_key`), ktorý plný resync zahodí; append-only tabuľka
  `key_lineage(old_id, new_id, proof)` plnená pri každom otvorení archívu
  zatiaľ nie je. Sonda nad všetkými pripnutými programami a uloženými
  protipríkladmi stavového stroja (152 behov) a nad 28 zaznamenanými
  programami (pamätá si každé prepojenie archívu, ktoré zariadenie kedy
  našlo, a hlási, keď sa neskôr nenašlo) nenašla žiadny prípad pre kľúč
  mimo denníka; 14 hlásení sa týka tímových kľúčov v `_is_key` (dva
  programy, oba prejdú), o ktorých rozhoduje denník a `key_store`. Je to
  pokračovanie (schéma, obnova kópie, web, telefón).
- Opätovné pridelenie na nástupcu (`_grant_again_on_successors`,
  `current_folder_key`) hľadá nástupcu aj tímového kľúča cez archív, lebo
  značka odobratia člena je v ňom; po plnom resyncu bez archívu sa grant pod
  vyradeným kľúčom znova nezapečatí. Nepatrí to k pečateniu položiek.
- Člen, ktorý drží aktuálny kľúč len v `key_store` (server stratil jeho
  obálku), má priečinok naviazaný na starý kľúč (review C19: kľúč na
  pečatenie vyberá zrkadlo) a svoje kópie nezapečatí znova, kým mu admin
  obálku nepošle znova; dokončí ich vlastník priečinka.
- Zmazanie, ktoré server už drží, ostáva pod nahradeným kľúčom (pozri
  vyššie, `TeamLogMachine@66`). Odobratý člen, ktorý ten kľúč má, preto zo
  servera otvorí poslednú verziu zmazanej položky. Nič nové sa tým
  neodhalí: tú verziu mohol čítať pred odobratím.
- Sonda k C12 nie je v repozitári. Postaví sa ako obal okolo
  `DEKManager.successor_of`, `DEKManager._successor_links` a `_is_key`, ktorý
  si pre každý trezor pamätá každé prepojenie archívu (starý kľúč → nový),
  aké kedy našiel, a hlási, keď sa neskôr pre ten istý starý kľúč nenájde
  (alebo `_is_key` nenájde archív, kde predtým bol); spustí sa nad
  pripnutými programami a zaznamenanými protipríkladmi.
- Záloha z času medzi re-key dočasného admina a vrátením roly (súrodenec
  lone-admin, `v2_between`): server drží objekt jeho kľúča aj položky pod
  ním, ale obálku toho kľúča pre admina (išla s vrátením roly) stratil.
  Kľúč tu nie je „stratený“ (server ho drží), admin ho neotvorí a člen
  obálku poslať nesmie: priečinok čaká. Východisko rukou: `sezam team-log
  hand-over` tomu členovi a späť (jeho odovzdanie zapečatí kľúč adminovi
  znova). Automaticky to opravené nie je a čakajúci stav to nepomenuje.
- Po plnom resyncu člena ostáva vo fronte zápis kľúča jeho osobného koreňa
  (`own_root_queued` v `sync_resync.py`, verziu server už má), ktorý sa
  nikdy nepošle ani nezmaže; „unpushed“ preto členovi ostáva. Je to aj na
  základe (`3d157e3`), prístup ani kľúč to neberie.
- Len desktop. Web (`app.js`, `reseal_targets` s nástupcami z archívov) a
  telefón pečatia znova po starom (plán WP8, WP10); rozhodnutie „kto pečatí“
  nie je v jadre (`send_decision`, plán WP7).
## Opravené: stratené kľúče sa posielajú znova na každej ceste (plán WP4, kritika C3; d11-saq2, sar2)

Po R1 (vyššie) držali kľúč zariadenia, ktoré ho otvorili; server ho však
nedostal späť. Reseed poslal kópie priečinkov účtu, ale nie kľúč iného účtu,
ktorým sú niektoré ešte zapečatené (kôš: náhrobok ostáva na kľúči, ktorým bol
zapečatený, R18-H3 – re-key druhého admina, ktorý potom nahradil re-key
účtu), ani archívy pod ním. Obnovená kópia (`sezam restore` kópie spred
plného resyncu, R11-P0-4) znova zaradila stratené priečinky a položky a
vlastné objekty kľúčov (SM87), ale nie archívy svojich re-keyov ani obálky
svojich zdieľaní. Nové zariadenie účtu, web a telefón tak kôš (alebo
zdieľaný priečinok člena) neotvorili nikdy (x1).

Teraz (`src/sezam/vault/key_resend.py`):
- reseed pošle každý kľúč, ktorým je zapečatená kópia, ktorú posiela, a ktorý
  by server inak nedostal (nahradený tímový kľúč iného účtu, alebo kľúč, ktorý
  zariadenie drží už len v `key_store`): ako objekt kľúča účtu, zabalený pod
  jeho KEK, o verziu vyššie, a s archívmi pod ním, ktoré dokazujú, ktorý kľúč
  to je. Len kým potvrdený denník dovolí účtu kľúč otvoriť (`unlock_dek`,
  inak `TeamKeyRefused`). Nič sa nepečatí znova a žiadna obálka sa nevyrába
  (server obálku na nahradený kľúč neprijme a objekt kľúča podpísaný účtom
  smie byť len pod jeho KEK: R7-G, kontrola zmeny hesla na serveri);
- obnovená kópia znova pošle aj objekty kľúčov (spoločné jadro
  `lost_by_server`, jedno pravidlo pre cestu obnovy aj pre push za obnovou,
  SM87), archívy svojich re-keyov, svoje obálky, ktoré potvrdený denník ešte
  dovoľuje (`envelope_valid`: nikdy členovi, ktorého denník odstránil), a
  kľúče, ktorými je zapečatené to, čo posiela znova;
- orákulum: po každom ustálení musí server ku každej kópii, ktorú podáva
  (živej aj v koši), podávať jej kľúč ako objekt `dek`
  (`_check_served_blobs_have_served_keys`), a nové zariadenie účtu musí
  prečítať všetko, čo číta niektoré zariadenie účtu, aj kôš
  (`_check_new_device_matches`). Prísnejšie ako „alebo dosiahnuteľný cez
  archívy“ z plánu: desktop drží archív len vedľa objektu kľúča, ktorý menuje
  (`dek_archive.replaced_by REFERENCES deks`).
Testy `tests/test_reseed_sends_every_named_key.py`,
`tests/test_restore_resends_lost_keys.py`, mutanty RD1 až RD4.

Spolu so zapečatením znova (plán WP3, vyššie): reseed znova zaradí všetko
do fronty, takže náhrobok na nahradenom kľúči je v tej chvíli neodoslané
zmazanie tohto zariadenia a push ho pred odoslaním zapečatí aktuálnym kľúčom
priečinka, ak ho zariadenie drží (plán, časť 5: tak sa ruší výnimka R18-H3,
na ktorej d11-saq2 závisel). Kópia na nahradenom kľúči iného účtu tak na
reseedovaný server odíde len vtedy, keď zariadenie aktuálny kľúč priečinka
nedrží (záložné pravidlo R18-H3); vtedy kôš otvára práve kľúč, ktorý pošle
`key_resend`. Pôvodný predpoklad testu (neodoslané zmazanie ostane na kľúči
člena až po reseed) od WP3 neplatí; test teraz používa odoslané zmazanie,
ktoré re-key po odovzdaní minul, a beží v dvoch variantoch: zapečatenie pri
reseede (kôš na aktuálnom kľúči, kľúč člena aj tak odíde) a záložné pravidlo
(náhrobok odíde nezmenený na kľúči člena; bez `key_resend` ho nové
zariadenie neprečíta, x1). Pinované programy d11-saq2 a sar2 už bez
`send_keys_of_queued_writes` prejdú (pokrýva ich WP3).

Kôš priečinka na stratenom kľúči (R13 d26-sa): reseed zo zariadenia, ktorého
tímový denník je pred jeho kópiami (pull uložil denník a potom spadol), dáva
priečinku na kľúči iného účtu nový kľúč. Zmazaný priečinok vynechal: jeho kôš
na serveri nebol a plný resync ostatných zariadení ho zahodil aj u nich (ostal
len v kópii, ktorú si plný resync uloží). Teraz ide kôš rovnako ako živé
položky. Keď stratený kľúč vyrobil sám admin, chýbal na serveri celý priečinok
aj so živými položkami; to rieši restore-2, ktorý z pravidla urobil všeobecné
(`lost_log_key.py`, mutant LK6, test
`tests/test_r13_d26_sa_reseed_behind_the_log.py`).

Čo reseed vynechal a iné zariadenie ešte má (R13 i9). Reseed zo zariadenia,
ktoré priečinok nikdy nevidelo (alebo jeho pull uložil len denník), ho na
server nedá, a plný resync ostatných ho zahodil aj u nich:
- iný počítač admina, ktorý má kľúč, si priečinok nechal, ale jeho položky
  zahodil (položka na kľúči priečinka svoj kľúč nemenuje). Teraz ostanú aj
  položky, aj cudzie, a idú na server samy;
- `sezam restore` kópie spred resyncu poslal len to, čo odoslalo samo toto
  zariadenie. Teraz pošle aj to, čo napísali iní, ak je to na vlastnom kľúči
  účtu alebo na aktuálnom kľúči priečinka, kam účet podľa denníka **teraz**
  píše (`resync_went_back.confirmed_copies`). Znížený člen nepošle nič cudzie
  a novšiu kópiu na serveri to neprepíše;
- kópia člena sa po `sezam server rejoin` neoznačila ako spred straty a jej
  obnovenie neposlalo nič. Rejoin to teraz zapíše (`rejoined_not_resynced`),
  prvý plný resync značku zoberie;
- nezdieľaný priečinok, ktorý člen vyrobil, kým bol adminom, zmizol pri každom
  reseede: server od člena kľúč priečinka neberie. Rejoin ho prepečatí kľúčom
  nadradeného priečinka, nikdy nie kľúčom, ktorý drží aj niekto iný; keď sa
  niektorý z kľúčov neotvorí, priečinok ostane, ako bol, a rejoin pokračuje;
- web a telefón uložia do súboru aj položky kolegov z priečinkov, kam účet
  píše, a telefón pri importe vráti priečinku kľúč, ktorý menuje denník.

`sezam pull --full-resync` povie, koľko priečinkov (menom) a položiek zariadenie
malo a server nie, a príkaz, ktorý ich vráti. Testy
`tests/test_r13_i9_reseed_leaves_a_folder_out.py`, mutanty IN1 – IN29.

Ostáva:
- Zdieľaný priečinok, ktorý má už **len člen**: jeho kľúč server od člena
  neberie. Člen ho po `sezam restore` číta u seba; na server sa vráti, keď mu
  admin odovzdá rolu (`sezam team-log hand-over`) a potom ju dostane späť.
- Webová stránka drží kópie len v pamäti a reseed ukončí jej prihlásenie, takže
  ju za zariadenie, ktoré priečinok ešte má, rátať nemožno (po obnove zo zálohy
  prihlásenie platí a súbor sa uloží).
- Položka, ktorú na nový server poslal admin, patrí adminovi; člen, ktorý ju
  napísal, ju číta, ale nemení (tak je to po každom reseede).

Zakladateľ odovzdal rolu a už nepríde (R13 i10). Zakladateľ urobil adminom
Dava (`sezam team-log hand-over`) a odišiel alebo ho Dave odobral; server potom
prišiel o databázu. Dave je jediný admin a reseed z jeho počítača tím nevrátil:
- server odmietol denník, lebo zakladateľ nemal účet, a ten mohlo vyrobiť len
  zakladateľovo zariadenie. Denník teraz vráti aj admin tohto servera, ktorý je
  zároveň adminom, **ktorým denník končí**, na vlastných kľúčoch; každý záznam
  sa overí. Iný člen, bývalý admin ani admin iného tímu nie. Zakladateľ sa vráti
  cez `sezam server rejoin` ako to, čo o ňom denník hovorí: člen, nikdy admin;
  odobratý sa nevráti;
- každý priečinok, ktorý zdieľal zakladateľ, ostal len na Davovom počítači:
  visí pod zakladateľovým koreňom, ktorý na server pošle iba zakladateľ. Dave
  ho nemohol presunúť ani premenovať a ďalší plný resync mu ho zahodil. Reseed
  ho teraz dá pod Davov koreň (`team_folders_home.py`); kľúč, členovia aj obsah
  ostanú. Názov bol zapečatený zakladateľovým kľúčom, takže sa priečinok volá
  svojím id, kým ho Dave nepremenuje (`sezam status` ho menuje);
- záloha staršia ako Davov účet ho nepozná a rejoin odmietne. Hláška teraz
  povie, čo ďalej: denník vráti synchronizáciou člen, ktorého záloha pozná;
  keď taký nie je, prevádzkovateľ spustí server na novej prázdnej databáze a
  Dave `sezam server reseed`.

Testy `tests/test_r13_i10_reseed_without_the_founder.py`, mutanty O3,
FO1 – FO6 a FO11 – FO25.

Ostáva:
- Denník dlhší ako 1000 záznamov pošle naraz (najviac 20 000) len počítač.
  Stránka a telefón ho vracajú po častiach a prvá časť končí pred odovzdaním
  roly, preto ju server odmietne; po reseede z počítača to nevadí.
- Keď Dave nemá počítač, len stránku alebo telefón, reseed nespustí (tak je to
  pre každého admina).

Zdieľaný priečinok v priečinku člena, ktorý odišiel (R13 i13). Zakladateľ
zdieľal `Work/Deep`, pričom `Work` je len jeho, odovzdal rolu Davovi a Dave ho
odobral. Bez akejkoľvek poruchy servera potom `Deep` chýbal na každom novom
počítači a stránke Dava aj členov: čo odobratý účet napísal hlbšie vo vlastnom
strome, neuzná nikto, kto to ešte nemá. Davov starý počítač ho čítal, ale
nemohol premenovať ani presunúť, a keď sa stratil, nemal ho z adminových
zariadení nikto. To isté platilo pre každého, kto raz viedol tím a odišiel.
- Najbližší push adminovho počítača alebo synchronizácia jeho stránky dá taký
  priečinok pod koreň admina (`team_folders_home.bring_removed_members_folders_home`,
  `bringWebFoldersOfRemovedHome`), aj keď ho to zariadenie ešte nevidelo a aj
  keď odobratie urobilo iné. Kľúč, členovia aj obsah ostanú. Admin, ktorý mal
  vždy len stránku, dostane pritom vlastný koreň.
- Názov bol zapečatený kľúčom odobratého, takže sa priečinok volá svojím id,
  kým ho admin nepremenuje; počítač aj stránka to povedia.
- Presunie sa len priečinok hlbšie než priamo pod koreňom odobratého. Ten, čo
  je priamo pod ním, vidí každé zariadenie; ostáva na mieste aj s názvom, ktorý
  mu dal vlastník (test stavového stroja
  `..._the_admin_puts_back_a_handover_and_removal_the_server_lost`).
- Čí je strom, hovorí podpis kľúča jeho vrchného priečinka (na stránke podpis
  toho priečinka). Kým je vlastník aktívny člen, priečinok ostáva, kde ho má.
- Platí to v každej hĺbke (`Work/Sub/Deep`), aj keď nové zariadenie neuznalo
  ani priečinky medzi tým.
- Presunie sa len zo stromu toho, kto podľa denníka viedol tím a vyrobil
  niektorý kľúč priečinka, a len keď ho tam podpísal on; nie z priečinka, ktorý
  má iný člen priamo pod jeho koreňom. Inak by čitateľ spolu so serverom zavesil tímový
  priečinok do stromu odobratého a admin by taký presun podpísal: všetky
  zariadenia by prišli o jeho miesto a názov.
- Posiela sa priamo, bez zápisu do fronty: keď bolo rýchlejšie iné zariadenie
  admina, server to odmietne, konflikt nevznikne a pull prinesie jeho kópiu.

Testy `tests/test_r13_i13_folder_in_a_removed_members_tree.py`, mutanty FH1 – FH38.

Ostáva:
- Odobratý, ktorý tím viedol, môže so serverom, ktorý mu pomáha, takto dať
  presunúť priečinok, ku ktorému kedysi vyrobil kľúč: presun podpísaný pred
  odchodom vyzerá rovnako. Stratí sa miesto a názov, kľúč ani obsah nie.
- Telefón priečinky nepresúva. Adminovi, ktorý má len telefón, taký priečinok
  chýba, kým sa neprihlási na stránke alebo na počítači.
- Priečinok priamo pod koreňom odobratého admin ani potom na počítači
  nepremenuje a nepresunie (názov je pod kľúčom odobratého). Obsah je dostupný.
- Kým zakladateľ ostáva členom, Dave jeho priečinok na počítači nepremenuje ani
  nepresunie (názov je pod zakladateľovým kľúčom). Premenuje ho zakladateľ, keď
  mu doň Dave dá zápis. Čítať a písať v ňom môžu všetci ako predtým.
- Nový počítač, ktorý taký priečinok odmietol ešte pred touto verziou, ho dostane
  od iného zariadenia admina alebo po `sezam pull --full-resync`.

Ostáva:
- Aktuálny kľúč priečinka, ktorý vyrobil iný účet, sa neposiela: otvára ho
  len obálka jeho autora a priečinok posiela jeho vlastník (pravidlo reseedu).
- Člen (`sezam server rejoin`) archívy ani kľúče iných účtov neposiela (server
  ich berie len od admina).
- Server obnovený zo zálohy stratil aj náhrobok obálky, ktorou re-key vzal
  odstránenému členovi starý kľúč; živá obálka na nahradený kľúč ostane na
  serveri, kým účet člena je zrušený (`revoked`). Nový kľúč ani nová obálka
  sa mu neposielajú.
- Obal org recovery na serveri sa znova neposiela automaticky: potrebuje
  heslo; stratu hlási SM69 a `sezam org-recovery-setup`.
- Web a telefón stále skladajú kľúče zo zrkadla (WP8, WP10); objekt kľúča,
  ktorý teraz server znova má, im však stačí.
- **Opravené (R13 removed-holds-key; bol to otvorený nález review 1 balíka
  pin-reconcile, B1): člen, ktorého log servera odobral, držal aktuálny kľúč
  priečinka.** V programoch `…-v2` držal m6 na konci aktuálny kľúč F1 z
  pridelenia zápisu od A, hoci ho log servera odobral (účet na serveri nie
  je, stav None, žiadna živá obálka). Poradie: B odobralo m6 v kroku 2, keď
  m6 ešte nemal žiadny priečinok („re-keyed 0“); operátor obnovil server zo
  zálohy staršej ako odobratie a A tam dalo m6 zápis do F1; m6 si kľúč
  otvoril; server stratil databázu a B ho naplnilo zo svojho denníka, ktorý
  odobratie má, pridelenie nie. Re-key odobratia hľadá priečinky člena podľa
  jeho obálok a prístupu v logu; full resync A obálku, ktorú server stratil,
  zahodil (pravidlo (b)) a log prístup nemal, takže F1 nikto nepre-kľúčoval.
  - Oprava (`src/sezam/vault/lost_grant_keys.py`): full resync si pri každej
    vlastnej obálke pre iného člena, ktorú server stratil (nie je medzi
    tými, ktoré server drží, ani medzi tými, ktoré ide poslať znova), zapíše
    kľúč, ktorý si člen mohol otvoriť (`withdrawn_holder_keys`, ako pri
    obálke stiahnutej bez re-key, SM24a). Člena, ktorého log servera už
    odobral a ktorého nijaká zmena čakajúca na zariadení nevracia, admin
    zaradí do frontu re-key hneď; člena odobratého neskôr zaradí pull, ktorý
    odobratie prinesie (`requeue_withdrawn_holders`). Re-key ide s ďalším
    `sezam push` ako re-key odvolania (`push_with_queued_revocations`); po
    rollbacku sa teda nič neposiela bez príkazu používateľa (D1) a front je
    čakajúci stav, ktorý `sezam status` ukazuje s cestou von. Členovia, ktorí
    priečinok majú podľa logu, dostanú obálku nového kľúča (žiadne x1).
  - Keď obnova vezme len obálku a zariadenie vráti na server stratené záznamy
    denníka (aj `access.set`), log členovi priečinok stále dáva a jeho
    odobratie priečinok pre-kľúčuje podľa prístupu v logu ako predtým; kľúč
    zahodenej obálky sa teraz zapíše aj tak. Rovnaký člen, ktorého log
    zariadenia rozvetvené odobratie iného zariadenia nahradí (obnovený server
    pokračoval odobratím z B), sa zaradí do frontu hneď pri full resync.
  - Stavový stroj: `_check_members` kontroluje „odobratý člen nedrží kľúč
    živého objektu ani živú obálku“ aj pre člena, ktorého log servera odobral
    a server nepozná (stav None), nielen pre stav `revoked` (sprísnenie).
    Testy: `test_no_member_the_log_removed_holds_the_key_of_a_live_object`
    (už bez xfail), `test_the_oracle_names_a_removed_member_the_server_does_not_know_holding_a_key`,
    `tests/test_r13_lost_grant_key_rekeyed.py`; mutanty LG1–LG8 (LG8: full
    resync si nezapíše kľúč obálky, ktorú zapečatil iný účet — re-key
    odvolania by ho bral ako zapečatený tu, aj keď ho tento účet otvoriť
    nevie, a push by sa zasekol, INV-7).
  - **Čo ostáva (presné okno).**
    - Vie o tom len desktop, ktorý pridelenie urobil (jeho obálka je v jeho
      databáze). Web ani mobil prístup k priečinku nedávajú (zdieľa vždy
      desktop, `access.set` nepodpisujú), takže z nich takéto pridelenie
      nevznikne; obálky, ktoré web pečatí pri re-key odvolania, dostávajú len
      členovia, ktorým priečinok dáva log (re-key ich odobratia priečinok
      nájde podľa prístupu v logu). Web ani mobil tento balík nemení. Ak sa zariadenie, ktoré pridelenie urobilo, už nikdy
      nesynchronizuje (stratené, zmazané) alebo nikdy neurobí full resync,
      nikto nevie, že odobratý člen kľúč pozná: drží ho, kým priečinok
      nepre-kľúčuje niečo iné. Kým F1 nie je pre-kľúčovaný, odobratý člen bez
      účtu nové zápisy zo servera nestiahne (prihlásenie mu server odmieta);
      prečítať by ich vedel len z kópie databázy servera (záloha, únik).
    - Medzi full resyncom tohto zariadenia a jeho ďalším `sezam push` (alebo
      synchronizáciou v GUI) re-key čaká vo fronte; zápisy do F1 v tom čase
      idú ešte pod starým kľúčom (ako pri každom odvolaní, ktorého re-key
      čaká).
    - Člen, ktorého log servera nepozná vôbec (napr. reseed z denníka, ktorý
      nemá ani jeho `member.add`), sa za odobratého nepovažuje: jeho stratené
      pridanie môže neskôr urobiť znova iné zariadenie alebo iný účet (to,
      ktoré ho pridalo, pri sledovaní rozvetveného denníka) a re-key by mu
      vzal priečinok, ktorý mu patrí. (Ak pridanie urobí znova toto
      zariadenie, jeho čakajúca zmena ho ukazuje ako aktívneho a do frontu
      nepríde ani tak.) Kľúč sa mu len zapíše. Log však nemôže odobrať člena,
      ktorého nepozná (core odmietne `member.remove` s `not_active`): ak
      zariadenie, ktoré ho pridalo, pridanie už nikdy neurobí znova, člen
      zostane neznámy natrvalo a kľúč drží, kým priečinok nepre-kľúčuje niečo
      iné — rovnaký dôsledok ako v prvom bode. Žiadny pripnutý program toto
      okno nedosiahne (review 1, N1: oracle rozšírený na každého člena so
      stavom None, ktorého log servera nepozná, v 48 programoch reseed,
      resync, rejoin a d13 nič nenašiel).

## Opravené: web drží kľúče, ktoré otvoril, a odmietnutý zápis pomenuje (plán WP8; sadk2, d11-saq3, tldk3)

sadk2 (SecondAdminMachine): „W: restore set-aside changes … sealed with an old
key generation“. Stránka skladala kľúče pri každom prihlásení a plnom pulle
len z kópií servera. Reseed poslal priečinok bez kľúča jeho druhej generácie,
ktorý stránka predtým otvorila; zmenu odloženú zmenou hesla (prevzatím
kľúčov účtu) obnova len znova podpísala pod tým kľúčom a server ju odmietal
navždy.

d11-saq3 (SecondAdminMachine): „W: create folder … failed: [object Object]“.
Stránka sa prihlásila, keď server stratil tímový denník, a kľúč priečinka
vybrala bez denníka (prvú generáciu). Denník sa medzitým vrátil s dvoma
re-key; server dávku odmietol (409, „sealed with an old key generation“).
Odpoveď po obnovenom tokene sa čítala surová („[object Object]“) a každé Retry
poslalo ten istý šifrový text znova.

Teraz:
- **Úložisko kľúčov (R1):** každý kľúč, ktorý pull otvorí pod autoritou
  denníka, sa drží v IndexedDB (`key_store:<účet>:<id KEK>:<id kľúča>`),
  zapečatený kľúčom odvodeným z KEK, s pôvodom v AAD (zdroj; genesis,
  priečinok a autor záznamu `folder.key`). Každý pull, aj plný po reloade,
  z neho doplní, čo server už neposiela; či záznam smie otvoriť, rozhoduje
  jadro (`held_key_use`) podľa denníka toho pullu. Kľúč, ktorý denník menuje
  a nedovolí držať, ide len na prebalenie. Iné bajty pod tým istým id sa
  uložia vedľa v karanténe (review C7).
- **Staré heslo neotvorí nič (D2, review C10):** záznamy pod KEK, ktorý zmena
  hesla inde nahradila, sa prebalia pod nový KEK, len keď používateľ zadá
  staré heslo: pri obnove odložených zmien, a keď nie je nič odložené, raz
  pri prihlásení (dialóg hesla). Keď ho odmietne (alebo odložené zmeny
  zahodí), záznamy pod starým KEK sa zmažú; nesprávne heslo ich nechá a ďalšie
  prihlásenie sa opýta znova. Zmena hesla na samotnej stránke (org recovery,
  zverejnenie kotvy s novým heslom) ich prebalí sama, v transakcii so svojím
  žurnálom; staré záznamy zmaže, keď zmenu prijme server (review 1 WP8, B2, B3).
- **Obnova a Retry pečatia znova (R3):** obnova odložených zmien zapečatí
  zmenu pod vyradeným kľúčom znova kľúčom, ktorý určí jadro (`reseal_target`
  s denníkom), z kľúča z úložiska; aj keď server objekt toho kľúča už nemá.
  Šifrový text, ktorý server odmietol pre denník, sa proti tomu istému
  denníku znova nepošle: uloženie stiahne denník servera, zapečatí zápis
  znova a pošle ho raz znova; Retry tak isto.
- **Pomenované stavy (R4):** `conflicts[].code`/`error` z 409 aj z odpovede 200
  sú stavy `waits_for_team_log` (server stratil denník, tldk3),
  `sealed_with_old_generation`, `waits_for_rekey`, `refused_by_team_log`
  a `refused_by_server`, s textom v lište Retry; nikdy „[object Object]“ ani
  „Atomic batch conflict“.

Testy `tests/test_r13_web_key_store.py`, `tests/test_r13_web_key_store_rules.py`,
`tests/test_r13_web_refused_write_named.py`,
`tests/test_r13_web_key_store_own_password_change.py`; mutanty KR5, WB1 až WB13
(WB8b, WB8c), WB14 až WB30; program `SecondAdminMachine-r13-d11-saq3-…`
a `SecondAdminMachine-r13-sadk2-…` v `tests/property_programs.json`.
Program sadk2 bol od základu ebed27d v `tests/known_open_programs.json`
(strict xfail, review B3-1 WP8, B3) pre falošný poplach orákula, nie pre chybu
produktu. Po reseed-authority (c48dc15) dostane premenovanie priečinka na
stránke W `error.session_ended` a leží v odloženom zázname pod starým KEK
(D2). Kontrola (b) orákula saved-copy ho pri prijatí obnoveného servera
počítala za stratené; s balíkom set-aside-check jeho vlastná kontrola tiež.
Stopa (web log, odložený záznam v IndexedDB, front, server) ukázala toto:
obnova so starým heslom premenovanie z drženého kľúča vymenenej generácie
zapečatí znova pod aktuálny kľúč priečinka a pošle ho. Obnovený server však
drží novšiu kópiu priečinka (verzia 3, pôvodné meno, po reseede
pre-kľúčovaná pod ten istý aktuálny kľúč, nad základom premenovania, verziou
2). Zápis preto čaká ako konflikt a settle zvolí „use the server's version“
práve pre tento objekt. Je to rozhodnutie používateľa, nie strata (skutočné
tlačidlo pred zahodením lokálnu verziu exportuje; akcia testovacej karty
volá zahodenie priamo a export orákulum nekontroluje). Kontrola odložených
zápisov však zápis sledovala len medzi krokmi a obnovu aj voľbu nevidela.
Teraz voľba „use the server's version“ zápis, ktorý orákulum drží ako
odložený, uvoľní, ale len keď bol jeho objekt v zozname konfliktov stránky
a stránka pre ten objekt pri voľbe ukazovala práve tento zápis (jeho stav,
nie kópiu servera) (`_web_discarded_set_aside`; mutanty SA7, SA8, SA9).
Zápis, ktorý obnova zahodí, je naďalej „is gone“, aj keď používateľ medzitým
rieši konflikt iného objektu (aj keď stránka zahodené premenovanie pri voľbe
ešte ukazuje), aj keď obnova nechá v konflikte ten istý priečinok s kópiou
servera (bez premenovania) ako lokálnou verziou (testy
`test_sadk2_*` v `tests/test_r13_web_set_aside_held_not_lost.py`). Že obnova
v programe pečatí z drženého kľúča pod iný kľúč, overuje
`test_sadk2_the_restore_reseals_the_rename_and_the_choice_for_it_discards_it`;
mimo orákula ju drží
`tests/test_r13_web_key_store.py::test_a_change_set_aside_under_a_replaced_key_is_sealed_again_by_its_restore`.

Ostáva:
- Zápis, ktorý čaká vo fronte stránky (aj obnovený z odloženého záznamu), a
  re-key priečinka nad jeho základom (iné zariadenie, alebo reseed obnoveného
  servera ako v sadk2) sa stretnú ako konflikt, hoci re-key obsah nezmenil.
  Jadro (`decide`) pozná len verziu a hash, nie obsah. Web nemá „ponechať
  moje“: Retry proti novšej verzii nikdy neuspeje a „Použiť verziu servera“
  lokálnu verziu exportuje a zahodí. Zmenu treba urobiť znova ručne.
- Kontrola odložených zápisov po kroku (`_check_web_set_aside_held`) berie
  zápis ako znova zaradený do frontu podľa id objektu, nie podľa obsahu:
  obnova, ktorá zápis zahodí a ten istý objekt nechá vo fronte alebo
  v konflikte bez neho, prejde, ak k nej dôjde v kroku programu (nie v settle).
  Poctivá stránka to nerobí; je to medzera orákula z a32f7f5, nie chyba
  produktu (review 1 sadk2, N1).
- `TeamLogMachine-r12-run48687804982-tl` nie je trieda úložiska kľúčov
  (náhrobky zapečatené vyradeným kľúčom); opravil ho plán WP3 (vyššie).
- Po zmene hesla na inom zariadení web nemá transakciu, v ktorej by kľúče
  prebalil: zostávajú pod starým KEK, kým sa prihlásenie (alebo obnova
  odložených zmien) neopýta na staré heslo. Kto ho nepozná (napr. po org
  recovery na inom zariadení), dialóg zruší a kľúče sa zmažú (D2 má prednosť
  pred R1); kľúč, ktorý server ešte posiela, sa pri tom istom prihlásení
  uloží znova pod novým KEK. Staré heslo sa dá odvodiť len so stavom hesla,
  ktorý si prehliadač pamätá (`kdf_states`, najviac 8). Keď sú záznamy pod
  KEK starším ako 8 zapamätaných stavov a novší starý stav sa pamätá, každá
  odpoveď je „nesprávne heslo“ a otázka sa vracia pri každom prihlásení, kým
  ju používateľ nezruší (vtedy sa zmažú). Odvodenie skúša každý zapamätaný
  stav po jednom (Argon2), na pomalom zariadení to môže trvať sekundy.
- Vlastná zmena hesla stránky (review 2 WP8, B1): čistenie žurnálu maže len
  záznamy, ktoré žurnál prebalil (originály) alebo zapísal (kópie). Kľúč,
  ktorý stránka uložila pod starým KEK až potom (POST zmeny zlyhal a relácia
  pokračovala), ostane a ďalšie prihlásenie s novým heslom sa naň opýta
  (`offerWebKeysOfOldKek`). Ak opakovanie žurnálu dostane 409, hoci zmenu už
  prijal skorší pokus so stratenou odpoveďou (kľúč sa medzitým zmenil inde),
  zmažú sa kópie; originály ostanú pod starým KEK a otázka na staré heslo ich
  zachráni, len kým si prehliadač pamätá jeho stav. Prebalenie číta cieľový
  záznam mimo transakcie, ktorá zapisuje: záznam, ktorý iná karta medzi nimi
  zapíše pod to isté id, kontrola C7 nevidí a prebalenie ho prepíše (nízke
  riziko; obe karty držia kľúč, ktorý otvorili).
- Žurnál, ktorý už žiadne prihlásenie nedokončí (review B3-1 WP8, B1): POST
  zmeny hesla stránky zlyhal pred serverom a heslo sa potom zmenilo inde.
  Prihlásenie, ktorého KEK nie je ani starý, ani nový KEK žurnálu, a soľ
  servera nie je soľ žurnálu, žurnál zahodí (`dropDeadKekRotationJournal`)
  a nič iné: originály, ktoré prebalil, aj jeho kópie sú potom záznamy pod
  iným KEK a otázka na staré heslo ich prebalí, alebo pri odmietnutí zmaže.
  Originály, ktoré čakajúci žurnál prebalil, sa skrývajú pred otázkou aj pred
  mazaním len v relácii pod jeho novým KEK (prípad `settleUnfinishedKekRotation`).
  Predtým ich čakajúci žurnál skrýval pod každým KEK: nikdy sa neponúkli,
  nezmazali ani nepoužili, staré heslo ich otváralo a kľúč, ktorý server
  stratil, ostal pri každom prihlásení nepoužiteľný (x1). Test
  `test_a_change_the_server_never_saw_hides_nothing_after_a_change_elsewhere`,
  mutanty WB26 až WB29. Ak bola zmena stránky prijatá (stratená odpoveď) a heslo
  sa potom zmenilo inde, otázka prijme staré heslo zmeny stránky aj heslo pred
  ňou (prebalí sa to, ktoré si prehliadač pamätá a ktoré používateľ zadá; zvyšok
  sa potom zmaže).
- Bez potvrdeného denníka (napr. na ceste bez denníka) idú kľúče z úložiska
  do množiny kľúčov, ktoré jadro (`folder_key`) pozná; pečatiaci kľúč nových
  zápisov sa nevyberá cez jadro s denníkom (požiadavka (2) plánu WP8 nie je
  urobená). Zápis pod starou generáciou server odmietne a stránka ho zapečatí
  znova (R3).
- Pamäť odmietnutého šifrového textu si pamätá aj priečinok, ktorý bol pri
  odmietnutí ešte vo fronte tejto stránky (R13 sa2: položka v priečinku
  vytvorenom offline pod tímovým priečinkom, „sealed with another folder's
  team key“). Keď ten priečinok odíde, rovnaký šifrový text sa pošle znova
  (`webSendsRefusedAgain`; test `tests/test_r13_web_item_in_queued_folder.py`,
  mutant WB25). Položka, ktorej priečinok je na serveri (nie vo fronte), sa
  proti tomu istému denníku znova nepošle (mutant WB30). Iná zmena stromu na serveri (napr. priečinok, ktorý medzitým
  poslalo iné zariadenie) pamäť nezruší; rozhodne pull s novou hlavou
  denníka alebo nové prihlásenie.
- Pomenované stavy a pamäť odmietnutého šifrového textu sú len v pamäti
  relácie. Po reloade plný pull a pečatenie v Retry rozhodnú znova; ten istý
  odmietnutý text môže ísť raz za reláciu.
- Bez potvrdeného denníka (server ho stratil) stránka tímové kľúče z úložiska
  neotvorí (viazaný záznam je neaktívny) a tímový zápis čaká
  (`waits_for_team_log`), kým ho niektoré zariadenie nevráti (review C10).

## Opravené: web pošle zmenu z fronty cez re-key, ktorý obsah nezmenil (N4, recenzie 1 a 2 balíka sadk2)

Stránka mala vo fronte úpravu položky alebo priečinka v zdieľanom priečinku
(sieť nešla). Admin potom odobral člena a re-key zapečatil položky priečinka
znova o verziu vyššie: ten istý obsah pod novým kľúčom (rovnako re-key
reseedu alebo odovzdania roly). Stránka túto verziu nad základom svojej úpravy
brala ako konflikt „modified on the server“: Retry nemohol nikdy uspieť,
„ponechať moje“ nebolo a jediná cesta von („Use the server's version“) zmenu
exportovala a zahodila; import exportu otvoril ten istý konflikt znova.
Desktop („keep local“) a telefón („Keep my changes“) zmenu ponechať vedia.
Po každom re-key po odobratí člena tak web offline úpravy len zahodil
a používateľ ich musel urobiť ručne znova (nie x1: zmena sa ukázala
a exportovala, nič sa nestratilo bez voľby používateľa).

Teraz:
- **Kópia základu:** pull si ku konfliktu odloží kópiu, na ktorej bola
  úprava urobená (`base_object`): kópiu, ktorú stránka drží (overenú pri
  pulle, po reloade z checkpointu) alebo ktorú držal predchádzajúci konflikt,
  len ak je to presne základ úpravy (verzia aj hash). Inú kópiu nie (mutant
  WB36): re-key skutočnej úpravy iného člena by inak vyzeral ako nezmenený.
- **Rovnaký obsah sa rozhoduje z otvorených textov:** novšia kópia servera
  a kópia základu sa otvoria kľúčmi, ktoré stránka drží a smie použiť
  (`state.deks` a nahradené kľúče, ktoré jadro dovolí otvoriť,
  `state.supersededDeks`), a porovná sa celý dešifrovaný obsah (kanonický
  JSON oboch obalov položky, meta aj dáta, so všetkými kľúčmi: meno, tagy,
  ostatné kľúče meta, polia, `notes` telefónu; pri priečinku jeho meta),
  politika zápisu (`write_policy`, chýbajúca = `owner_only`), živosť a rodič
  (`webCopiesHoldTheSameContent`; revízia 2, B2). Nikdy podľa toho, čo o kópii hovorí server
  (hlavička kľúča, verzia, kód): server by inak mohol stránku prinútiť
  prepísať skutočnú úpravu iného člena (WB32).
- **Rebase:** pri rovnakom obsahu stránka úpravu zapečatí znova nad verziou
  servera (`rebaseWebConflictsOverUnchangedContent`): o verziu vyššie (aj nad
  každou verziou, ktorú stránka z objektu poslala, ako desktopový
  `_rebase_local`), so základom (verzia, hash) servera, pod kľúčom, ktorý
  by teraz dostal zápis do jej priečinka (revízia 7, B1: `webRebaseWriteKey`
  cez `resolveWriteDekId`, ako telefónov `_writeDekId`: v tímovom priečinku
  aktuálny kľúč denníka, v osobnom strome jeho kľúč, inak kľúč kópie, ktorú
  stránka drží, dovedený k nástupcovi, ktorého určí jadro `reseal_targets`;
  po re-key je to nový kľúč priečinka, po presune do iného stromu kľúč
  toho stromu). Automatický rebase len vtedy, keď je tento kľúč nástupcom
  vlastného kľúča zmeny podľa jadra (re-key po odobratí, reseedu alebo
  odovzdaní; nikdy presun do iného stromu, revízia 8, B1, WB84) a kľúč
  kópie servera vedie k tomu istému kľúču (WB79), a konflikt nahradí len
  zápis, ktorý prijme pravidlo zápisu jadra (`authority_write_refusal`, WB80).
  Úprava ostáva vo fronte a Retry ju pošle s kontrolou verzie servera; Retry,
  ktorý konflikt stretol sám, ju po svojom pulle pošle hneď (WB40).
- Konflikt ostáva presne ako doteraz pri: inom obsahu (skutočná úprava, aj
  keď ju re-key potom zapečatil znova: porovnáva sa so základom úpravy, nie
  s predposlednou kópiou), kópii, ktorú stránka neotvorí (WB33), presune na
  serveri (iný rodič, WB34; aj presun nadradeného priečinka do iného
  kľúčového stromu, ktorý položku zapečatil znova pod kľúčom toho stromu,
  revízia 8), náhrobku na serveri (WB35), chýbajúcej kópii
  základu (WB39) a novom kľúči priečinka, ktorý tu ešte nie je (čakanie
  jadra, WB38).

- **„Keep my changes“ (voľba používateľa):** lišta konfliktu ponúka aj
  ponechanie zmeny, ako desktop („keep local“) a telefón: po potvrdení
  (`sync.keep_mine_confirm`) sa zmena zapečatí nad verziu servera, ktorú
  konflikt menuje (`keepWebConflictedChanges`; aj pri inom obsahu, to je
  výslovná voľba používateľa a zmena servera sa nahradí), pod kľúčom, ktorý
  by teraz dostal zápis do jej priečinka (revízia 7), a Retry ju pošle
  s kontrolou verzie servera: novšia verzia medzitým je znova konflikt.
  Zápis, ktorý pravidlo zápisu jadra odmietne, konflikt nenahradí (ostáva
  „Use the server's version“). Odmietnutie denníkom (bez verzie servera) nie
  je verzia, na ktorej sa stavia (WB43). Mutanty WB41 až WB43.

Testy `tests/test_r13_web_rebase_over_rekey.py` (reálny server: odobratie
člena počas úpravy vo fronte, cez obnovenie aj len cez Retry; úprava je na
serveri pod aktuálnym kľúčom, číta ju zostávajúci člen a odobratý nedostane
nič; útoky: skutočná úprava inde, aj s re-key nad ňou, ostáva konfliktom
a nič sa neprepíše) a `tests/test_r13_web_rebase_over_rekey_rules.py`
(stránkové funkcie so skutočnou kryptografiou: server klame inou kópiou,
kópiou, ktorú stránka neotvorí, presunom, náhrobkom; čakanie na kľúč; výber
kópie základu; „Keep my changes“); mutanty WB31 až WB43 (revízia 1:
WB44 až WB50).

Ostáva:
- Stránka porovnáva len s kópiou základu, ktorú drží. Konflikt uložený
  staršou verziou stránky (bez `base_object`), keď stránka základ už nedrží
  (stiahla medzitým novšiu verziu), ostáva konfliktom; tak isto zmena
  z importu neodoslaných zmien, ktorej základ stránka nikdy nemala.
- Zmazanie vo fronte webu nad re-key konfliktom vôbec nie je (Retry ho
  pošle); zmazanie proti skutočnej úprave iného člena je konflikt, ktorý
  vyrieši „Keep my changes“ alebo „Use the server's version“. Náhrobok na
  serveri (zmazanie iným klientom) sa s obsahom základu neporovnáva: úprava
  vo fronte nad ním ostáva konfliktom.
- Re-key obsah nemení (revízia 2, B1): desktop zapečatí presne bajty,
  ktoré otvoril, web oba obaly položky so všetkými kľúčmi. Kópia, ktorú
  nejaký klient pri prepečatení predsa zmení (staršia verzia desktopu pred
  touto opravou pridala každému poľu `sort_order: 0`, chýbajúce časy
  `created_at`/`modified_at` nastavila na „teraz“ a zahodila `notes`
  telefónu), sa ukáže ako zmena obsahu: konflikt (bezpečná strana) s cestami
  von „Keep my changes“ a „Use the server's version“. Taký re-key už na
  serveri leží (urobený pred touto verziou desktopu), ten sa neopraví:
  úprava webu nad ním ostáva konfliktom.
- Desktop a telefón konflikt nad re-key sami nerebasujú; pýtajú sa
  používateľa a „keep local“ / „Keep my changes“ zmenu zapečatí pod
  aktuálnym kľúčom priečinka (desktop `tests/test_keep_local_retired_dek_n9.py`,
  telefón `tests/test_team_log_phone_unsent_rekey.py`; telefón priečinky
  neupravuje, len vytvára a maže). Stavový stroj pri webe naďalej volí
  „use the server's version“ pre každý zostávajúci konflikt; „Keep my
  changes“ webu nevolí.
- „Keep my changes“ na webe nahradí zmenu, ktorú drží server; jej kópiu
  stránka neexportuje (export pred „Use the server's version“ drží len
  vlastnú zmenu stránky). Konflikt presunu do vlastného podpriečinka
  (`folder_move_cycle`) server odmietne znova; ostáva „Use the server's
  version“.
- „Keep my changes“ na webe platí naraz pre všetky konflikty lišty (jedno
  potvrdenie s ich počtom); desktop a telefón sa pýtajú po položkách.
- Kópia servera zapečatená nahradeným kľúčom (ktorý jadro stránke dovolí
  otvoriť, `state.supersededDeks`) s obsahom základu sa rebasuje len vtedy,
  keď jej autora (podpis overený pri pulle) prijme pravidlo autority jadra
  (revízia 4, B1): nič nové sa neprečíta a zmena ide von pod aktuálnym
  kľúčom priečinka. Kópiu, ktorú podpísal člen len na čítanie alebo
  odobratý člen, stránka nepoužije ako základ; ostáva konfliktom.

### Revízia 1 (recenzia 1 balíka web-rebase)

- **B1, server vráti id späť:** stránka mala vo fronte úpravu, re-key urobil
  v2, desktop skutočnú úpravu v3 a stránka ju ukázala ako konflikt (drží v3).
  Server potom id vrátil na kópiu re-key v2 (klamúci server alebo čiastočná
  obnova). Id vo fronte berie pull bez pravidla držanej kópie jadra
  (`decide_pulled_batch` rozhoduje proti zmene vo fronte), takže v2 sa stala
  kópiou servera v konflikte, obsah sa zhodoval so základom a stránka
  rebasovala: skutočná úprava v3 sa prepísala a desktop držal inú v3.
  Teraz konflikt nesie najnovšiu kópiu, ktorú stránka z id videla (`seen`,
  `webNewestSeen`: najvyššia verzia z pullov, držaných kópií aj odpovedí
  odmietnutého pushu, a podpísaná kópia tej verzie; dve rôzne kópie tej
  istej verzie sú ekvivokácia podľa `against_held` jadra). Pull aj odmietnutý
  push ju prenášajú ďalej (WB47, WB45). Rebase len na kópiu, ktorá je
  presne tá najnovšia videná (`webIsNewestSeen`, `against_held` = `same`,
  WB44); inak konflikt ostáva. Nová verzia zmeny je nad každou verziou,
  ktorú stránka poslala, drží alebo videla (WB46): nikdy nepodpíše druhú
  kópiu verzie, ktorú pozná. Test útoku s reálnym serverom
  `test_a_server_rolled_back_to_the_re_keys_copy_stays_a_conflict`
  (konflikt ostáva po obnovení aj po Retry, server ostáva na vrátenej
  kópii, nič sa nepošle).
- **B2, stráže bez testu:** „rovnaký obsah“ je celý obsah, nie len polia
  (premenovanie, tag, iný kľúč meta a premenovanie priečinka ostávajú
  konfliktom, WB48); kópia verzie základu s iným hashom nie je základ
  a nič sa nerebasuje (WB49); „Keep my changes“ sa pýta pred nahradením
  úpravy iného člena: test klikne na tlačidlo lišty, odmietnuté potvrdenie
  nezmení nič, potvrdené zmenu ponechá (WB50).
- Ostáva: záznam `seen` žije s konfliktom. Držaná kópia id vo fronte ide so
  serverom späť (ako doteraz; kontrolný bod checkpointu chytí návrat
  `commit_seq`), takže ak by server id vrátil skôr, než stránka novšiu kópiu
  pri konflikte videla, stránka o nej nevie a rebasuje na to, čo videla
  (to je potom najnovšia kópia, ktorú kedy videla; skutočnú úpravu, ktorú
  neukázala, nemôže rozpoznať žiadny klient).

### Revízia 2 (recenzia 2 balíka web-rebase)

- **B1, položka, ktorú napísal web, sa nerebasovala:** re-key desktopu
  (`_rekey_rows`) obsah položky neprepečatil, ale prečítal do `EntryMeta`
  a `EntryData` a zapísal znova: každé pole dostalo `sort_order: 0`, chýbajúce
  `created_at`/`modified_at` sa nastavili na „teraz“ a kľúče, ktoré model
  nepozná (`notes` telefónu v obale dát), zmizli. Formulár webu píše polia
  ako `{key, value, sensitive}`, takže pre každú položku, ktorú web vytvoril
  alebo naposledy upravil (bežný prípad používateľa webu), stránka videla
  zmenu obsahu a úprava vo fronte ostala konfliktom; kladné testy prešli len
  preto, že ich položku vytvoril desktop. Teraz re-key desktopu zapečatí pod
  novým kľúčom presne bajty, ktoré otvoril (meta aj dáta; meta priečinka už
  predtým), JSON len overí. Re-key webu (`buildWebRekeyBatch`) a prepečatenie
  vlastného zápisu pod nástupcom kľúča (`resealUnderFolderSuccessor`, aj
  `resealOwnWritesUnderSuccessors`) zapečatia oba obaly položky so všetkými
  kľúčmi (predtým zlúčený pohľad `decryptEntryPayload`, ktorý z dát drží len
  `fields`: `notes` telefónu sa strácali pri každom re-key aj na webe, strata
  dát používateľa). Telefón re-key priečinkov nerobí (prepečatí len vlastné
  neodoslané zápisy). Testy: `test_an_item_the_web_wrote_rebases_over_a_desktop_re_key`
  (reálny server: web vec upraví online, potom offline; desktop odoberie
  člena; bajty kópie po re-key sú tie isté, úprava sa rebasuje a dostane
  na server pod aktuálnym kľúčom, číta ju Alice aj desktop, Bob nič),
  `test_a_re_key_keeps_every_key_of_the_items_data[desktop|web]` (položka
  v tvare telefónu s `notes`; po re-key desktopu aj webu `notes` ostanú)
  a `test_a_write_resealed_under_the_successor_keeps_every_key_of_its_data`;
  mutanty WB51 až WB53.
- **B2, rebase vrátil zmenu politiky zápisu:** vlastník alebo admin prepne
  „shared“ ako novú verziu s rovnakým otvoreným textom (pri položke bez
  `modified_at` v meta, teda každej z webu alebo telefónu). Porovnanie
  ju vzalo ako re-key a prepečatená zmena (`{...local, ...sealed}`) poslala
  politiku, ktorú mala zmena vo fronte; server politiku od vlastníka alebo
  admina prijme. Príklad: admin obmedzí položku na `owner_only`, stránka
  vlastníka mala úpravu z času, keď bola zdieľaná, a bez otázky vrátila
  `shared`. Teraz sa rebasuje len pri rovnakej politike kópie základu
  a kópie servera (chýbajúca = `owner_only` na oboch stranách); server, ktorý
  o politike klame, spôsobí len konflikt. Porovnáva sa aj celý obal dát
  (predtým zlúčený pohľad `decryptEntryPayload`, len `fields`): zmena
  `notes` telefónu je zmena obsahu. Test
  `test_a_change_of_who_may_write_is_no_re_key` (zmena politiky v oboch
  smeroch ostáva konfliktom, rovnaká politika je re-key) a prípad `notes`;
  mutanty WB54 (bez kontroly politiky), WB55 (zlúčený pohľad).
- **B3, kľúč z denníka:** priečinok testov s reálnym serverom je tímový
  (kľúče sú záznamy `folder.key`), ale re-key po odobratí člena pošle aj
  archív, ktorý stránka overí, takže denník aj archív menujú ten istý
  kľúč. V pulle navyše prepečatenie fronty (`resealQueuedUnderSuccessors`,
  to isté volanie jadra s denníkom) presunie zmenu pod aktuálny kľúč skôr,
  než príde rebase; vlastná voľba kľúča rebasu (`webSealingKeyNow`) je druhá
  línia a platí aj pre „Keep my changes“. Test s reálnym serverom
  `test_the_rebase_takes_the_team_logs_key[served|withheld]` (tímový
  priečinok, odobratie Boba počas úpravy vo fronte, archív doručený aj
  zadržaný serverom): úprava ide pod kľúč, ktorý menuje denník, číta ju
  Alice, Bob nič. Voľbu rebasu samotnú pripína
  `test_the_rebase_seals_under_the_key_the_team_log_names` (denník menuje
  nový kľúč, archív žiadny) a prípady „čakaj“: kópia servera pod nahradeným
  kľúčom, ktorý stránka ešte drží, s novým kľúčom priečinka, ktorý tu nie je
  (podľa archívu aj podľa denníka), ostáva konfliktom; pod nahradeným kľúčom
  by zmena išla k odobratému členovi. Mutanty WB56 („čakaj“ ako „zapečať pod
  kľúčom zmeny“, M18 recenzie) a WB57 (denník sa ignoruje, M19).
- Ostáva: odmietnutý push si odloží kópiu základu, ale jeho odpoveď menuje
  len verziu servera (bez obsahu). Konflikt, ktorý Retry stretol a ktorého
  rebase sa vtedy nedal (napríklad kľúč ešte nebol tu), sa rebasuje až po
  pulle, ktorý kópiu servera doručí znova (plný pull, reload); dovtedy ostáva
  konfliktom s cestami von. Retry po svojom pulle odmietnutie denníkom pri
  odosielaní rebasovanej zmeny nehlási ako hlavná slučka (upozornenie
  namiesto súhrnu); zmena ostáva vo fronte a ďalší Retry ju spracuje.
- **Recenzia 3 (len testy a mutanty, kód sa nemení):**
  - **B1, reload:** najčastejší prípad N4 je úprava offline, zatvorená
    karta, odobratie člena inde a nové otvorenie stránky s prihlásením. Nová
    karta nemá kópie tejto relácie; základ zmeny berie pull z checkpointu,
    ktorý uložila posledná karta (`state.syncObjects || state.fullPullHeld`
    v `pullAndBuildTreeLocked`). Test s reálnym serverom
    `test_a_queued_edit_rebases_after_a_reload` (karta zatvorená, IndexedDB
    odovzdaná novej karte): pri prihlásení ani pri refreshi nie je konflikt,
    Retry pošle úpravu pod novým kľúčom, desktop aj Alice čítajú `web-edit`,
    Bob nič. Mutant WB58 (len `state.syncObjects`, A2 recenzie).
  - **B2, meta z webu:** formulár webu zapisuje metadáta položky bez
    `created_at`/`modified_at`. Keby re-key desktopu metadáta znova prečítal
    do modelu `EntryMeta`, pridal by obe časové pečiatky (teraz) a zahodil
    neznáme kľúče, a úprava každej položky vytvorenej na webe by ostala
    konfliktom. Testy `test_an_item_the_web_created_rebases_over_a_desktop_re_key`
    (položka vytvorená webom, úprava offline, odobratie Boba: re-key nezmení
    ani bajt metadát, úprava ide von pod novým kľúčom) a
    `test_a_re_key_keeps_every_key_of_the_items_meta[desktop|web]` (neznámy
    kľúč metadát re-key prežije na desktope aj na webe). Mutant WB59 (A8).
  - **B3, dôvera v denník:** voľba kľúča (`webSealingKeyNow`) berie tímový
    denník len vtedy, keď mu jadro verí (`team_log_trusted`: potvrdený
    genesis, žiadne odmietnutie). Denník, ktorému neverí (podvrhnutý alebo
    nepotvrdený genesis, odmietnutý denník), by inak mohol menovať nahradený
    kľúč odobratého člena alebo „čakaj“ nad nástupcom, ktorý dokazuje
    podpísaný archív. Test `test_a_team_log_the_page_does_not_trust_steers_no_key`
    (nedôveryhodný denník menuje kľúč, ktorý tu nie je, archív dokazuje
    OLD → NEW: rebase pod NEW). Mutant WB60 (A3).
  - Ostáva (nezmenené, poznámka recenzie): rebase a „Keep my changes“
    prepečatia zmenu z fronty cez zlúčený pohľad `decryptEntryPayload`, nie
    oba obaly bez zmeny ako `resealUnderFolderSuccessor`. Dnes je každá zmena
    vo fronte úprava z webu (len `fields`), takže sa nič nestratí; zmena
    z fronty s ďalšími kľúčmi dát (napr. `notes` telefónu) by ich pri rebase
    stratila.

### Revízia 4 (recenzia 4 balíka web-rebase)

- **B1, podvrhnutá novšia kópia od účtu, ktorý nesmie zapisovať:** rebase
  staval na každej kópii servera, ktorej podpis overil niektorý známy účet.
  Pravidlo autority jadra (`authority_unauthorized_writes`, na webe
  `unauthorizedWrites` / `writesNotToSeal`, recenzia a159e97 H4 „nikdy
  znova nezapečatiť a nepodpísať“) takú kópiu len skrylo z pohľadu. Server
  spolu s členom len na čítanie (drží kľúč priečinka aj obsah základu) alebo
  s odobratým členom (drží nahradený kľúč, stránka ho otvorí cez
  `state.supersededDeks`) mohol nad skutočnou úpravou, ktorú stránka už
  videla, podať novšiu kópiu s presným obsahom základu. Tá sa stala
  najnovšou videnou, prešla porovnaním obsahu a stránka podpísala verziu nad
  ňou: skutočná úprava sa prepísala bez ekvivokácie u ktoréhokoľvek klienta
  (na a32f7f5 to ostávalo konfliktom, teda regresia tohto balíka). Teraz
  `rebaseWebConflictsOverUnchangedContent` stavia len na kópii, ktorú tento
  pull použil (`webIsAppliedCopy`: záznam v `state.syncObjects` s podpisom
  overeným pri pulle je presne kópia servera v konflikte, `against_held` =
  `same`) a ktorej autora pravidlo autority jadra prijme (`writesNotToSeal`
  s tímovým denníkom stránky: id v ňom sa preskočí). Kópia, ktorú posúdiť
  nemožno (iná kópia, než pull použil, žiadna; priečinok nad ňou stránka
  nepozná; denník, ktorý stránka odmieta, `state.teamLogRefusal`), sa
  nepoužije. Testy útoku s reálnym serverom (oba červené na 1aeea2a):
  `test_a_forged_newer_copy_by_a_read_only_member_stays_a_conflict`
  a `test_a_forged_copy_by_the_removed_member_under_the_old_key_stays_a_conflict`
  (konflikt ostáva po obnovení aj po Retry, nič sa nepošle, desktop číta
  skutočnú úpravu); prípady pravidiel `foreign_signer`,
  `foreign_signer_old_key`, `not_applied`, `nothing_applied`, `log_refused`.
  Mutanty WB61 (bez kontroly autority), WB62 (súdi sa držaná kópia, nie
  kópia servera), WB63 (rebase aj pri odmietnutom denníku).
  „Keep my changes“ sa nemení: je to výslovná voľba používateľa.
- **B2, ekvivokácia pri najnovšej verzii:** stránka najprv videla kópiu re-key
  X verzie v3 (obsah základu; rebase sa vtedy nedal, napr. kľúč ešte nebol
  tu), potom inú podpísanú v3 Y (skutočná úprava) a server potom podal znova
  X. Jedinou strážou je príznak `split` záznamu `seen`; doterajší prípad
  `equivocated` videl skutočnú úpravu ako prvú, takže ho chytilo aj
  porovnanie obsahu. Prípad `equivocated_x_first` v testoch pravidiel;
  mutanty WB64 (`webNewestSeen` nikdy nenastaví `split`) a WB65
  (`webIsNewestSeen` ho ignoruje).
- Ostáva: pravidlo autority súdi podpis, ktorý pull overil, a tímový
  denník, ktorý stránka drží. Člen so zápisom, ktorý spolu so serverom podá
  kópiu s obsahom základu nad úpravou iného člena, je zapisovateľ, ktorého
  denník prijme: to je jeho vlastná (podpísaná) zmena späť, nie podvrh, a
  stránka na nej stavia rovnako ako na kópii re-key (desktop sám rebase
  nerobí, používateľ tam volí „ponechať moje“). Príklad: Alice má vo fronte
  úpravu hesla z v1; Carol (člen so zápisom) zmení heslo na v2 a potom späť
  na v1; stránka Alice vidí obsah základu a jej úprava ide von bez
  konfliktu. Bez tímového denníka jadro prijme len
  zápisy tohto účtu (organizácia je jeden účet), takže rebase vtedy stavia
  len na vlastných kópiách účtu (re-key jeho iného zariadenia).

### Revízia 5 (recenzia 5 balíka web-rebase)

- **B1, prijímajúca strana kontroly autority nebola pripnutá:** každý
  pozitívny test rebase staval na kópii podpísanej vlastným účtom stránky
  (stránka admina nad re-key jeho desktopu alebo webu; v testoch pravidiel
  „podpísané týmto účtom“). Typický používateľ N4 je však člen, ktorého
  priečinok re-keyuje admin: kópiu re-key podpisuje admin a rebase prejde
  len preto, že pravidlo autority jadra (`writesNotToSeal` s tímovým
  denníkom) toho autora prijme. Mutant, ktorý stavia len na vlastných
  kópiách účtu, alebo súdi autora bez tímového denníka, by N4 vrátil každému
  členovi, ktorý nie je admin, a všetky testy by prešli. Produktový kód sa
  nemení (je ten z b04c3ba); pribudli testy s reálnym serverom:
  `test_a_members_queued_edit_goes_out_over_the_admins_desktop_re_key`
  a `test_a_members_queued_edit_goes_out_over_the_admins_web_re_key`
  (Alice, člen so zápisom, vytvorí položku na webe a offline ju upraví; admin
  odoberie Boba z desktopu alebo zo svojej webovej stránky; kópia re-key je
  podpísaná adminom; po obnovení nie je konflikt, Retry pošle úpravu pod
  novým kľúčom podpísanú Alice, Bob nedostane nič a desktop ju prečíta).
  Mutanty WB66 (rebase len na kópiách podpísaných týmto účtom) a WB67
  (autorita bez tímového denníka, `unauthorizedWrites` bez denníka), oba
  zabité týmito testami.
- Ostáva: test pravidiel (harness bez skutočného denníka) prípad prijatého
  cudzieho autora nemá; pokrývajú ho len testy s reálnym serverom vyššie.

### Revízia 6 (recenzia 6 balíka web-rebase)

- **B1, „Ponechať moje zmeny“ na nepodpísanej verzii bez hranice
  (produktová chyba z e626ad8):** verziu zmeny po Keep stránka brala ako
  `max(verzia servera, držaná, videná, odoslané) + 1`, kde verzia servera
  a „videná“ verzia pochádzajú aj z nepodpísaného `server_version` odpovede
  409 (`PushObjectResult`). Jedna zlhaná odpoveď s `server_version`
  2147483647 a potvrdený Keep zaradili zápis s verziou 2147483648. Server
  (`SyncObject.version` aj `.base_version`: `0 ≤ v ≤ 2^31-1`) ho odmietol
  s HTTP 422 pri každom Retry, aj keď už bol poctivý; jadro rozhodlo
  `keep_unsent`, takže už nikdy nebol konfliktom (žiadne „Použiť verziu
  servera“ ani Keep) a Retry na ňom skončil, takže ani offline úprava inej
  položky zaradená po ňom neodišla. Ostal len export (INV-7). Rovnako
  dopadla zlhaná záporná verzia (základ −1: 422), zlhaný hash, ktorý nie je
  SHA-256 hex (základ s ním: 422), a hash, ktorý chýba (základ len podľa
  verzie: server odmietne 426). Na a32f7f5 (bez Keep) z tej istej lži ostal
  obyčajný konflikt.
- **Oprava** (`web/static/js/app.js`):
  - `WEB_MAX_OBJECT_VERSION = 2147483647` (hranica servera) a
    `webObjectVersion`: verzia mimo `[0, 2^31-1]` nie je verzia;
  - `rebasedOnWebServerCopy` vráti null (konflikt ostáva), keď základ nie je
    verzia, ktorú server udrží, keď základ nemá hash, alebo keď by nová
    verzia bola nad `WEB_MAX_OBJECT_VERSION`;
  - `webNewestSeen` neberie verziu mimo rozsahu (ani z toho, čo si
    konflikt uložil skôr), takže jedna lož nezdvihne podlahu Keep navždy;
  - konflikt z odmietnutia (`namedCopy`) berie `server_payload_hash` len ako
    64 hex znakov, inak žiadny (Keep potom nestavia);
  - stráž „odmietnutie denníka (bez verzie servera) nie je verzia“ sa
    presunula z `keepWebConflictedChanges` do kontroly základu
    v `rebasedOnWebServerCopy` (tá ju pokrýva; mutant WB43 teraz mení ju);
  - `server/app/unsigned_fields.py`: webové položky
    `PushObjectResult.server_version` a `.server_payload_hash` opisujú
    použitie v Keep a že lož spôsobí len nový konflikt alebo ponechá
    konflikt, nikdy zápis, ktorý server odmietne natrvalo.
- **Testy:** `tests/test_r13_web_keep_over_a_lied_version.py` (reálny
  server, červený na 2390a7a): štyri lži v jednej odpovedi 409 (verzia
  2^31-1, 2^31+5, −1, hash „zz“), potom Keep a offline úprava inej položky;
  žiadne 422/426, druhá položka odíde, server drží len verziu pod hranicou;
  pri poctivom serveri Keep zmenu pošle pod aktuálnym kľúčom priečinka
  (Bob nedostane nič, Alice a desktop ju prečítajú), pri lži 2^31-1 Keep
  ostane konfliktom a „Použiť verziu servera“ frontu vyprázdni. V teste
  pravidiel `test_keep_mine_never_goes_above_what_the_server_holds` (Keep na
  2^31-1, 2^31+5, −1, bez hashu: konflikt ostane, nič sa nezapečatí;
  videná verzia 2^40 nie je podlaha). Mutanty WB68 (hranica), WB69 (rozsah
  vo `webNewestSeen`), WB70 (rozsah základu), WB71 (tvar hashu
  z odmietnutia), WB72 (základ bez hashu), WB73 (rozsah uloženej videnej
  verzie), všetky zabité.
- **Poznámky recenzie (prežívajúce ad hoc mutanty) pripnuté:** C3 (podlaha
  aj nad odoslanými verziami: `above_sent`, WB74), C4 (držaná kópia je
  videná: `held_newer`, WB75), C7 (odmietnutý Retry si ponechá základ
  konfliktu, keď pull posunul držanú kópiu za neho: reálny server,
  `test_a_refused_retry_keeps_the_changes_base_after_a_pull_moved_on`,
  WB76), C8 (zmena urobená na náhrobku sa neporovnáva: `tombstone_base`,
  WB77).
- **Ostáva:**
  - lož v rozsahu, napríklad `server_version` 2^31-1 alebo 2^31-2, zdvihne
    podlahu Keep pre ten objekt na hranicu (stránka nikdy nepodpíše druhú
    kópiu verzie, ktorú videla menovanú alebo odoslala); Keep potom pre ten
    objekt nič neurobí (bez hlásenia) a cestou von ostáva „Použiť verziu
    servera“ (zmena sa exportuje). Server, ktorý takto klame, môže zápis aj
    tak zahodiť (withholding);
  - Retry stále skončí na zápise, ktorý server odmietne inou chybou 4xx než
    konfliktom (existujúce správanie pred touto sériou; Keep ho už
    nevytvorí).

### Revízia 7 (recenzia 7 balíka web-rebase)

- **B1, rebase a „Keep my changes“ pod kľúčom zmeny, nie priečinka
  (produktová chyba z feada07 a e626ad8, regresia INV-7):** obe pečatili
  zmenu pod cieľ jadra (`reseal_targets`) jej *vlastného* kľúča. To je
  aktuálny kľúč priečinka len pri re-key s dokázaným nástupcom. Presun
  priečinka do iného kľúčového stromu (desktop `move_node` →
  `moved_subtree_keys`/`reseal_moved_subtree`; podpriečinok tímového
  priečinka nemá vlastný kľúč) zapečatí každú položku znova o verziu vyššie,
  s tým istým obsahom a rodičom, pod kľúčom cieľového stromu, ktorý nie je
  nástupcom starého; podpisuje ju prijatý zapisovateľ. Všetky stráže N4
  prešli a stránka úpravu z fronty rebasovala pod kľúč starého stromu
  (`as_is`). Pravidlo zápisu jadra ju potom pri každom Retry, obnovení
  aj reloade odmietlo („sealed with another folder's team key“); konflikt
  už nebol, takže „Use the server's version“ nemalo čo zahodiť a Keep sa
  neponúkal: zmena ostala vo fronte navždy (ostal len export). Na a32f7f5
  z toho istého ostal konflikt, ktorého „Use the server's version“ frontu
  vyprázdni. „Keep my changes“ nad skutočnou úpravou plus presunom skončil
  rovnako. Bez tímového denníka by ten istý rebase poslal položku z Fin
  (alebo z osobného stromu) pod kľúčom Ops: čitateľnú pre členov starého
  stromu, nie nového.
- **Oprava** (`web/static/js/app.js`):
  - `webRebaseWriteKey`: kľúč, ktorý by teraz dostal zápis zmeny do jej
    priečinka (`local.parent_ref`), `resolveWriteDekId` (webový náprotivok
    telefónovho `_writeDekId`, ktorý používa jeho `keepLocalChange`): v
    tímovom priečinku aktuálny kľúč denníka, v osobnom strome jeho kľúč,
    inak kľúč kópie, ktorú stránka drží (serverovej: presun ju zapečatil pod
    kľúčom nového stromu), dovedený k nástupcovi jadra (`webSealingKeyNow`).
    Keď ho stránka teraz nevie určiť (kľúč ešte nie je tu, priečinok nevidí),
    konflikt ostáva. Rebase aj Keep pečatia pod ním (mutanty WB78, WB81,
    WB82);
  - čakanie jadra na nástupcu vlastného kľúča zmeny ostáva (kľúč, ktorý tu
    ešte nie je: konflikt ostáva; WB37, WB38);
  - automatický rebase len vtedy, keď kľúč novšej kópie servera po
    `reseal_targets` vedie k tomu istému kľúču (porovnanie po jadre, nie so
    surovým kľúčom: kópia pod nahradeným kľúčom sa rebasuje pod nástupcu;
    WB79);
  - `webWriteRuleTakes`: pred `state.outbox[id] = next` a zahodením
    konfliktu (v `rebaseWebConflictsOverUnchangedContent` aj
    `keepWebConflictedChanges`, oboje cez `rebasedOnWebServerCopy`) sa spustí
    pravidlo zápisu jadra, to isté, ktoré spúšťa push
    (`assertTeamLogAllowsWrite` → `authority_write_refusal`). Zápis, ktorý
    odmietne, konflikt nenahradí (WB80); inú chybu vyhodí ako push.
- **Výsledok** (revízia 8 to zmenila: presun je už len konflikt s Keep
  a „Use the server's version“, automaticky sa nerebasuje): úprava z fronty
  nad presunom priečinka do Fin alebo do koreňa trezoru (osobný strom)
  odíde pod kľúčom nového stromu: Alice (Fin) ju
  prečíta, Bob (len Ops) nedostane nič. „Keep my changes“ nad skutočnou
  úpravou plus presunom zmenu pošle pod kľúčom Fin. Nikdy „žiadny konflikt
  a odmietnutie navždy“.
- **Testy:** `tests/test_r13_web_rebase_over_a_move.py` (reálny server,
  červený na 27dc50a: presun do Fin, do koreňa, a Keep nad úpravou plus
  presunom; aj po reloade) a v teste pravidiel
  `test_the_rebase_takes_the_key_a_write_into_the_folder_takes_now`
  (kópia pod kľúčom, ktorý nie je nástupcom kľúča zmeny: rebase pod ním,
  nikdy pod starým; tímový priečinok: kópia pod nahradeným kľúčom ide pod
  aktuálny kľúč denníka; Keep po presune; odmietnutie pravidlom zápisu pri
  rebase aj Keep) a prípady `team_other_key` a `untrusted_team_folder`.
  Prípad `untrusted_team` (denník, ktorému jadro neverí, neurčí nástupcu) sa
  presunul na kľúč iného priečinka denníka: v priečinku, ktorý denník menuje,
  zápis teraz berie kľúč denníka ako každá úprava (a push zápis do tímu pri
  nedôveryhodnom denníku aj tak odmietne), takže konflikt počká.
- **Poznámky recenzie:** D14 (dĺžka 64 hex znakov hashu z odmietnutia) má
  prípad lži `short_hash` (63 hex znakov) a mutant WB83. Pomocník
  `WebTab.keep_mine` klikne len na tlačidlo lišty zobrazenej teraz (nie na
  staré z predošlej lišty) a bez konfliktu hlási, že tlačidlo nie je.
- **Stráže, ktoré nový výber kľúča v teste pravidiel zakryl:** mutanty WB33
  (kópia, ktorú stránka neotvorí), WB34 (kópia v inom priečinku) a WB63
  (rebase pri odmietnutom denníku) po oprave B1 prežili, lebo harness kľúč
  zápisu do F nenašiel a nezapečatilo sa nič ani bez stráže. Nové prípady
  `unopened_held_key` (hlavička menuje držaný kľúč NEW, ktorý kópiu
  neotvorí), `moved_key_found` (kľúč F sa nájde) a `log_refused_personal`
  (osobný strom, kde zápis pri odmietnutom denníku ide von) ich zabíjajú.
- **Ostáva:**
  - pri presune *bez* tímového denníka berie zápis kľúč kópie, ktorú stránka
    drží (ako každá úprava webu); server, ktorý stránke podstrčí kópiu
    podpísanú týmto účtom pod iným držaným kľúčom, ovplyvní kľúč rovnako ako
    pri bežnej úprave (pravidlo autority prijme bez denníka len zápisy tohto
    účtu);
  - zápis odmietnutý pravidlom zápisu sa najprv zapečatí (podpíše) a potom
    zahodí; nikam sa nepošle;
  - Retry po vlastnom pulle pošle rebasovaný zápis bez
    `resealUnderFolderSuccessor`/`webSendsRefusedAgain` hlavnej slučky;
    pri inej chybe než konflikt ju vyhodí (zdokumentované od revízie 2).

### Revízia 8 (recenzia 8 balíka web-rebase)

- **B1, automatický rebase na podvrhnutom presune (produktová chyba z
  revízie 7, 6e05118; na a32f7f5 ostáva konflikt a nič sa nepošle; x1):**
  admin zdieľa Fin s Alice (zápis) a Carol (čítanie) a Ops s Carol (zápis)
  a Bobom (čítanie); Fin/Sub (bez vlastného kľúča) drží položku x a stránka
  admina má vo fronte offline úpravu x. Carol (Fin len číta, v Ops píše
  a drží kľúč Ops) so serverom podvrhne presun: Sub o verziu vyššie
  s rodičom Ops a x o verziu vyššie s presne tým istým obsahom, obe pod
  kľúčom Ops a podpísané Carol. Pull stránky obe kópie odmietne (denník:
  Carol vo Fin nepíše) a pohľad drží Sub vo Fin, ale stránka ich uloží
  v `state.syncObjects`. Výber kľúča rebase z revízie 7
  (`webRebaseWriteKey` → `resolveWriteDekId` → `webTeamFolderAbove`
  nad `state.syncObjects`) išiel za uloženým Sub do Ops, takže kľúč zápisu
  bol kľúč Ops = kľúč podvrhnutej kópie, a kontrola autority rebase
  (`writesNotToSeal(state.syncObjects)`) aj `webWriteRuleTakes` súdia
  uložené kópie proti nim samým (predchádzajúci stav = súčasný), takže
  presun z Fin nevidia. Stránka úpravu rebasovala a Retry poslal x v3
  podpísanú adminom pod kľúčom Ops: Bob (nikdy nebol vo Fin) prečítal nové
  heslo a Alice (zápis vo Fin) x stratila (`TeamKeyRefused`), aj keď sa
  server potom správa poctivo, lebo kópiu nesie podpis admina. Stráž „pohľad
  túto verziu prijal“ nestačí: ďalší pull súdi znova s predchádzajúcim
  stavom = `state.syncObjects` a odmietnutý presun „vyperie“.
- **Oprava** (`rebasedOnWebServerCopy`): automatický rebase pečatí len pod
  nástupcom vlastného kľúča zmeny, ktorého určí jadro
  (`own === to`, `own` = `webSealingKeyNow` kľúča zmeny), a len keď kópia
  servera ide pod ten istý kľúč. To je presne re-key (po odobratí člena,
  reseede, odovzdaní roly), čo N4 rieši; nikdy iný kľúčový strom. Presun
  priečinka (poctivý aj podvrhnutý) je konflikt, ktorý vyrieši používateľ:
  „Keep my changes“ (výslovná voľba, pod kľúčom, ktorý by teraz dostal zápis
  do priečinka) alebo „Use the server's version“ (vyprázdni frontu).
  Prečo: kľúč zápisu stránky ide za presunom priečinka, ktorý stránka
  uloží aj vtedy, keď ho jej pull odmietol, a stráž autority v rebase nie
  je verdikt pullu. Mutant WB84 (bez `own !== to`), WB79 upravený (bez
  kontroly kľúča kópie servera).
- **Testy:** `tests/test_r13_web_rebase_over_a_forged_move.py` (reálny server,
  červený na d43642d: podvrhnutý presun od Carol; konflikt ostáva, Retry nič
  nepošle, x ostáva kópiou Carol, „Use the server's version“ frontu
  vyprázdni, Bob úpravu nikdy neprečíta); `tests/test_r13_web_rebase_over_a_move.py`
  teraz pre poctivý presun do Fin aj do koreňa očakáva konflikt s ponúknutým
  Keep aj Retry: Keep pošle úpravu pod kľúčom nového stromu (Alice ju vo Fin
  prečíta, Bob nič), „Use the server's version“ frontu vyprázdni a nechá
  kópiu presunu; aj po reloade. V teste pravidiel prípad `no_successor`
  ostáva konfliktom (nič sa nezapečatí).
- **Poznámka E1:** stráž `!state.deks[to]` je na automatickej ceste po
  oprave nedosiahnuteľná (`to === own` a `own` musí byť v `state.deks`),
  pre Keep je poslednou obranou pred pečatením: `resolveWriteDekId` v
  tímovom priečinku bez jeho aktuálneho kľúča vyhodí chybu (konflikt
  ostáva) a inde menuje kľúče, ktoré stránka drží, takže na stránke ju
  dnes nedosiahne žiadna známa cesta. Prípad `keep.write_key_not_held`
  (pravidlo zápisu nahradené tak, že menuje kľúč, ktorý tu nie je: Keep
  nič nezapečatí, konflikt ostáva) a mutant WB85 ju pripínajú.
- **Čakanie jadra (WB38):** keďže automatický rebase pečatí len pod `own`,
  čakanie na nástupcu vlastného kľúča zmeny (`own` tu nie je) je tam aj
  čakaním na `to`; pre Keep ostáva potrebné: prípad `keep.waits` (kľúč
  zmeny OLD vedie k LATER, ktorý tu ešte nie je, kópia, ktorú stránka drží,
  je pod NEW: Keep nič nezapečatí pod NEW, konflikt ostáva).
- **Oprava popisu:** kontrola autority v rebase nesúdi „kópiu, ktorú
  aplikoval tento pull“: `writesNotToSeal(state.syncObjects)` súdi uložené
  kópie proti nim samým, takže presun, ktorý pull odmietol, nevidí. Preto
  automatický rebase smie pečatiť len pod nástupcom vlastného kľúča zmeny.
- **Ostáva (existovalo už na a32f7f5, x1):** P7, „Keep my changes“ po
  podvrhnutom presune a P5; opravené v úlohe web-p7 (nasledujúca časť).

### web-p7: odmietnuté kópie oddelene, P7 a P5 (recenzia 9 balíka web-rebase, N1)

- **P7 (x1 a únik, existovalo na a32f7f5 aj f9e3773):** Carol (Fin len
  číta, v Ops píše) so serverom podvrhne presun Fin/Sub do Ops (a x pod
  kľúčom Ops). Pull stránky obe kópie odmietol (denník), ale uložil ich
  v `state.syncObjects`. Kľúč zápisu (`resolveWriteDekId` →
  `webTeamFolderAbove`) chodil po uložených kópiách, takže aj bežná online
  úprava x išla podpísaná adminom pod kľúčom Ops: Bob (Ops, nikdy vo Fin)
  ju prečítal, Alice (zápis vo Fin) x stratila (`TeamKeyRefused`). Ďalší
  delta pull súdil uloženú kópiu proti nej samej (predchádzajúci stav =
  súčasný) a plný pull („Use the server's version“, reload) súdil bez
  predchádzajúceho stavu: oba presun „vyprali“ a pohľad potom ukázal Sub
  v Ops. Sonda (delta pull, dva pully, plný pull, reload, podvrh len Sub)
  poslala úpravu vo všetkých piatich prípadoch pod kľúčom Ops.
- **Oprava (pull):** kópie priečinkov a položiek, ktoré pravidlo autority
  odmietne, sú oddelene v `state.refusedCopies` (ako desktop, ktorý ich
  preskočí); `state.syncObjects` drží kópiu prijatú predtým. Všetko, čo
  zápis berie (strom priečinka, kľúč, kto smie písať: `resolveWriteDekId`,
  `assertTeamLogAllowsWrite`, `writesNotToSeal`, re-key, rebase), číta len
  prijaté kópie. Každý pull súdi proti kópiám prijatým predtým, plný pull
  proti tým, ktoré stránka držala, a stav servera, ktorý používateľ
  výslovne prijal pri obnove, proti kópiám, ktoré stránka pri tom odložila
  (recenzia 1, B1, nižšie). Odmietnutá kópia sa nahradí prijatou a zvyšok
  sa súdi znova v tom strome (najvyššia odmietnutá najprv: poctivá úprava
  x pod Sub sa neodmietne kvôli podvrhnutému presunu Sub; čo je pod
  odmietnutou kópiou, ktorú stránka nikdy neprijala, ostáva odmietnuté
  s ňou). Pohľad ukáže prijatú kópiu aj po reloade; kópiu, ktorú skorší
  pull odmietol a neskorší prijme (denník ju teraz pustí), ukáže namiesto
  tej, ktorú ukazoval predtým. Hash stavu ostáva hashom servera (odmietnuté
  kópie v ňom sú).
- **Cesta von:** server súdi zápis vo svojom (podvrhnutom) strome, preto
  úpravu x pod kľúčom Fin odmietne („sealed with another folder's team
  key“): konflikt s Keep a „Use the server's version“. „Keep my changes“
  (výslovná voľba) postaví zmenu na kópiu servera, ktorú stránka drží, a
  vráti nad ňou priečinky, ktorých kópiu odmietol denník (Sub tak, ako ho
  stránka prijala: ten istý obsah, rodič a kľúč, o verziu vyššie nad
  odmietnutou kópiou, podpis admina), ak pravidlo zápisu účtu dovolí ich
  zapísať. Potom Alice úpravu prečíta, Bob nie. Nie automaticky: odmietnutie
  môže spôsobiť aj denník, ktorého koniec server zadržal (skutočný presun
  člena, ktorému admin zápis dal), ako pri desktopovom `refused_for_good`.
  Úprava nad kópiou x, ktorú denník odmietol (podvrh na mieste), ide hneď:
  stavia na kópii servera a nahradí ju (ako desktopový R18-H3).
- **P5 (zaseknuté):** desktop admina presunie Sub do Ops, server nechá x vo
  verzii 1 (pod kľúčom Fin). Úprava vo fronte bola pri každom Retry
  odmietnutá pravidlom zápisu bez konfliktu: žiadne Keep ani „Use the
  server's version“. Teraz je to po pulle Retry konflikt s kópiou, ktorú
  stránka prijala: Keep ju zapečatí pod kľúčom, ktorý teraz dostane zápis
  do Sub (Ops, presun je skutočný), „Use the server's version“ ju zahodí.
  Výnimka: odmietnutie, ktoré ukončí re-key iného zariadenia („folder
  waits for a re-key“, „sealed with an old key generation“), čaká ako
  predtým. Pri podvrhnutom presune samotného Sub stránka drží Sub vo Fin,
  úprava ide pod kľúčom Fin a Keep vráti Sub (žiadny podvrhnutý presun sa
  nenasleduje).
- **Testy:** `tests/test_r13_web_refused_copies_apart.py` (reálny server,
  12 červených na f9e3773: úprava po podvrhnutom presune pri delta pulle,
  dvoch pulloch, „Use the server's version“ a reloade, podvrh len Sub, P9
  s Keep, „Use the server's version“ v P9, poctivá úprava pod podvrhnutým
  presunom, P5 s Keep aj „Use the server's version“, P5 s podvrhnutým Sub,
  kópia, ktorú denník pustí neskôr;
  zelené aj na f9e3773: podvrh x na mieste a skutočný presun člena, ktorý
  píše v oboch stromoch, stránka nasleduje);
  `tests/test_r13_web_refused_copies_rules.py` (pravidlá Keep a Retry).
  Mutanty WB86 až WB99.
- **Desktop a telefón:** sonda (reálny server, ten istý podvrh, potom
  úprava x) únik nenašla: obe odmietnuté kópie preskočia, Sub
  ostane vo Fin a úprava x ide pod kľúčom Fin. Server ju však odmietne pri
  každom pushi a pôvodne to nič nepomenovalo: obe zariadenia boli zaseknuté
  (cesta von len plný resync so zmenou v súbore). Desktop opravuje
  recenzia 1 (B4), telefón recenzia 2 (B1), obe nižšie.
- **Recenzia 1 balíka web-p7 (opravené):**
  - B1 (únik a x1): obnova, ktorú používateľ prijal (otázka ROLLBACK, jediná
    cesta von zo SM71, ktorú si klamúci server vynúti), súdila stav servera
    bez histórie (`previous` = null) aj v rekurzívnom plnom pulle, takže
    podvrhnutý presun Sub v obnovenom stave prijala: ďalšia úprava x išla
    pod kľúčom Ops, Alice x stratila. Teraz sa súdi proti kópiám, ktoré
    stránka odložila (`state.serverTakeover.held`), ako desktopový
    `full_resync(confirmed=True)` súdi proti svojim riadkom; odmietnuté
    kópie sú oddelene ako pri každom pulle. Platí pre obnovu pri delta pulle
    aj pri plnom pulle (reload).
  - B2 (zaseknuté aj pri poctivom serveri): nová položka vo fronte v Sub,
    ktorý desktop admina naozaj presunul do Ops, bola pri každom Retry
    odmietnutá („sealed with another folder's team key“) bez konfliktu.
    Teraz je to po pulle Retry konflikt bez verzie servera: Keep ju zapečatí
    znova pod kľúčom, ktorý v strome prijatom stránkou dostane zápis do jej
    priečinka (Ops), o verziu vyššie nad každou, ktorú stránka podpísala;
    „Use the server's version“ ju zahodí. To isté pre zmazanie, ktoré
    pravidlo odmietne (stratený prístup): konflikt, „Use the server's
    version“ ho zahodí. Kľúč (dek) konfliktom nie je (zahodenie by ho
    stratilo).
  - B3: nová položka v Sub po podvrhnutom presune: server ju odmietol, Keep
    bol ponúknutý, ale nič neurobil (žiadna kópia servera, na ktorej
    stavať), každé Retry ju odmietlo znova. Teraz ju Keep zapečatí znova pod
    kľúčom Fin a vráti Sub, kam ho stránka prijala: skončí uložená vo Fin,
    Bob ju neprečíta.
  - B4 (desktop, OPERATOR RULE): úprava x po podvrhnutom presune bola pri
    každom pushi konflikt, ktorý nič nepomenovalo (`sezam conflicts`: „No
    sync conflicts“). Teraz je to konflikt (`get_pull_conflicts`, pole
    `below_refused_folder`): `sezam conflicts resolve ID --keep local`
    (voľba používateľa, nie podmienená `refused_for_good`) vráti priečinok
    zariadenia nad odmietnutou kópiou a zmena skončí uložená vo Fin (Alice
    ju prečíta, Bob nie); `--keep server` zmenu zahodí a vráti kópiu, na
    ktorej bola urobená, ak ju server drží (podvrhnutý len Sub). Ak server
    drží len kópiu, ktorú denník odmietol (podvrhnutý aj x), zariadenie
    kópiu, na ktorej bola zmena urobená, nemá: `--keep server` odmietne a
    pomenuje `--keep local` (zahodenie samotné by nechalo zmenu neodoslanú
    a po pustení kópie denníkom by pull hlásil ekvivokáciu, sonda). Nová
    položka pod takým priečinkom: `--keep local` ju uloží vo Fin, `--keep
    server` ju zahodí.
  - B5: každá nová podmienka má mutant (WB100 až WB123, WD1 až WD9), ktorý
    test zabije; podmienky, ktoré sa ukázali ekvivalentné, sú odstránené.
- **Recenzia 2 balíka web-p7 (opravené):**
  - B1 (telefón, OPERATOR RULE): úprava x na telefóne po podvrhnutom
    presune bola pri každom pushi konflikt, `getSyncConflicts()` bol prázdny,
    takže ani „Keep my changes“, ani „Use the server's version“ nič
    neurobili; x na serveri ostal Carolin. Teraz pull telefónu drží (verziu,
    hash) každej kópie, ktorú denník odmietol (nie kópiu samotnú), push
    zapíše konflikt zmeny vo fronte pod takým priečinkom (len priečinok
    alebo položka) a `getSyncConflicts()` aj dialóg konfliktu ho ukážu
    (pole `below_refused_folder`), kým je zmena vo fronte a priečinok
    odmietnutý. „Keep my changes“ (voľba používateľa) dá do fronty znova
    každý odmietnutý priečinok nad zmenou tak, ako ho telefón prijal (ten
    istý obsah, rodič a kľúč, o verziu vyššie nad
    odmietnutou kópiou a na jej (verzii, hashi), len ak to denník účtu
    dovolí), zmenu postaví na odmietnutej kópii seba samej (ak ju pull
    odmietol) a pošle ju za nimi: x skončí pod kľúčom Fin, Sub vo Fin,
    Alice úpravu prečíta, Bob nie (podvrhnutý x aj len Sub, aj zmazanie x).
    „Use the server's version“ novú položku alebo priečinok zahodí; úpravu
    alebo zmazanie odmietne a pomenuje Keep: telefón kópiu, na ktorej bola
    zmena urobená, nedrží (riadok vo fronte má len jej verziu a hash) a
    kópiu servera pod odmietnutým priečinkom neberie (ani tú, ktorú pull
    odložil ako konflikt: súdená bola v strome servera s odmietnutým
    priečinkom v ňom).
  - B2: každá stráž má test a mutant: web WB124 až WB133 (Keep nechá zmenu
    priečinka vo fronte, napr. premenovanie offline; Retry, ktorého pull
    odmietnutie ukončí, zmenu pošle; cyklus odmietnutých priečinkov sa
    odmietne celý; kópia pustená neskôr sa neukáže nad zmenou vo fronte a
    jej náhrobok položku skryje; úprava stavia na odmietnutej kópii len pri
    odmietnutí denníkom; Keep chodí po strome stránky a neznámy kľúč ho
    nezhodí), desktop WD10 a WD11 (nová položka dve úrovne pod odmietnutým
    priečinkom je pomenovaná; po vrátení priečinka už konfliktom nie je),
    telefón PQ1 až PQ16. Ekvivalentné podmienky webu sú odstránené (filter
    typu v `fresh`, test identity v `takenNow`).
  - N1: Retry robí konflikt len z verdiktu pravidla zápisu (`writeRule`);
    brána (zakladateľ nepotvrdený na tomto zariadení, potvrdený denník
    nestiahnutý, aktuálny kľúč priečinka tu nie je) čaká pomenovaná ako na
    f9e3773 a ďalšie Retry zmenu pošle.
- **Recenzia 3 balíka web-p7 (opravené, telefón):**
  - B2 (OPERATOR RULE, N1 recenzie 1): hash stavu telefónu počítal zmenu vo
    fronte riadku, ktorý server potvrdil (riadok drží `commit_seq`), s jej
    novým obsahom. Stav na nezmenenej sekvencii sa tak zmenil tu, nie na
    serveri: pull na tej istej sekvencii po úprave dal „STATE MISMATCH“ aj
    bez podvrhu. Aplikácia najprv pushuje, takže to prišlo po každom pushi,
    ktorý server odmietol: pri P7 v bežnom poradí (telefón stiahne podvrh
    skôr, ako sa úprava urobí) zlyhal každý Sync, dialóg konfliktu sa nikdy
    neukázal (len „Sync failed“; „STATE MISMATCH“ dialóg plného resyncu
    neponúkne) a ani plný resync to neukončil. Doterajší zápis („cesta von je
    dialóg plného resyncu“) bol nesprávny. Teraz sa zmena vo fronte počíta
    ako kópia, na ktorej stavia (`base_version` a `base_hash` tak, ako sú, s
    rodičom, typom a cieľom riadku, živá: telefón nič nepresúva), a riadok,
    ktorý „Keep my changes“ postavil na kópii odmietnutej denníkom (priečinok
    vrátený, zmena na odmietnutej kópii seba samej), tak, ako ho hash rátal
    pred Keep (tú kópiu checkpoint telefónu nedrží; inak po pushi, ktorý
    server odmietne znova, „STATE MISMATCH“). Test
    `tests/test_r13_phone_state_hash_queued_change.py`: bez podvrhu pull po
    úprave a push, ktorý server odmietne na tej istej sekvencii; P7 v
    bežnom poradí (podvrhnutý x aj len Sub) skončí uložené vo Fin, Alice
    úpravu prečíta, Bob nie; Keep a znova odmietnutý push.
  - B1 (OPERATOR RULE): dve zmeny pod tým istým odmietnutým priečinkom a
    jedno „Keep my changes“ zamkli push telefónu natrvalo (HTTP 426 pri
    každom Sync, nič sa neodoslalo). Prvé Keep vrátilo Sub; pre druhú zmenu
    sa Sub už nerátal ako odmietnutý a zmena sa postavila na kópii servera
    danej len verziou (bez hashu), ktorú server odmietne pre celý request.
    Teraz zmena, ktorej konflikt je zapísaný, ostáva na ceste pod
    odmietnutým priečinkom, kým záznam odmietnutia stojí (priečinok už
    vrátený sa preskočí, zmena stavia na odmietnutej kópii seba samej), a
    žiadne Keep nepostaví zmenu na kópii servera, ktorej hash telefón nedrží
    (zmena ostane odložená ako konflikt).
  - B3: položka podvrhnutá na mieste (Carol znova podpíše x v tom istom
    priečinku pod kľúčom Fin): denník ju odmietne, nad ňou nie je odmietnutý
    priečinok a úprava telefónu bola konflikt pri každom pushi, ktorý nič
    nepomenovalo. Teraz je to konflikt (pole `server_copy_refused`) a Keep
    zmenu postaví na odmietnutej kópii a nahradí ju (ako web a desktop).
  - B4: pull telefónu súdil kópie v strome po pulle vrátane odmietnutých
    kópií. Teraz ich súdi v strome kópií, ktoré prijal (ako web): odmietnutá
    kópia sa nahradí tou, ktorú telefón drží, a zvyšok sa súdi znova,
    najvyššie odmietnutie najprv. Carolin x pod podvrhnutým presunom sa tak
    odmietne aj vtedy, keď telefón x zmazal (predtým ho len odložil ako
    konflikt), a poctivá úprava Alice stiahnutá spolu s podvrhnutým presunom
    Sub sa prijme (predtým ju telefón odmietol a držal v1). „Use the server's
    version“ vezme kópiu, ktorú pull prijal a odložil, aj pod odmietnutým
    priečinkom (poctivá úprava iného zariadenia; predtým KeepMineRequired a
    Keep, jediná voľba, úpravu laptopu prepísal).
  - B5: Keep pred zápisom posúdi každý priečinok, ktorý vráti; ak ho denník
    účtu zapísať nedovolí (Alice smie Fin už len čítať), Keep sa odmietne
    pomenovane („Tímový denník túto zmenu nedovolí … Nič sa neuložilo.“) a
    nič sa nedá do fronty ani nepošle. „Use the server's version“ úpravy
    alebo zmazania hlási KeepMineRequired, len keď Keep niečo urobí (vráti
    priečinok, postaví zmenu na odmietnutej kópii) a denník ho dovolí; inak
    (Keep denník odmietne, alebo bol urobený a server push odmietol znova)
    zmena ostane nevyriešená a aplikácia ponúkne plný resync: zmena ide do
    súboru exportu a telefón vezme stav servera.
  - Test `tests/test_r13_phone_keep_below_refused_review3.py` (reálny
    server), mutanty PQ17 až PQ30 (PQ3, PQ8, PQ11, PQ13, PQ15 nasledujú
    zmenené riadky). `tests/test_crypto.py::...::test_conflict_shadow_participates_in_rollback_state_hash`,
    ktorý commit recenzie 2 (50eaa24) rozbil, je opäť zelený.
- **Recenzia 4 balíka web-p7 (opravené):**
  - B1 (x1 a únik): opätovné posudzovanie odmietnutých kópií pri pulle
    (web `pullAndBuildTreeLocked`, telefón `teamLogRefusedPulls`) skončilo
    po 64 prechodoch a čo ešte neposúdilo, prijalo. Každý prechod odmietne
    len najvyššie nové odmietnutie. Carol so serverom znova podpísala 64
    priečinkov, ktoré obeť drží, ako reťaz do Ops (O1 v Ops, každý O_i pod
    O_(i-1)) a Sub pod jej koniec: Sub sa nikdy neposúdil. Na webe ostal
    podvrhnutý Sub v `state.syncObjects`, kľúč zápisu bol kľúč Ops a úprava
    x admina po Keep išla pod kľúčom Ops (Bob ju prečítal vlastným kľúčom
    Ops; klamúci server by ju vzal bez kliknutia). Na telefóne sa podvrhnutý
    presun použil: x z telefónu zmizol a nová položka v Sub sa po odmietnutí
    serverom zahodila (regresia commitu recenzie 3, jeho rodič presun
    odmietol). Teraz sa posudzuje, kým neostane žiadne nové odmietnutie
    (každý prechod pridá aspoň jednu kópiu, takže skončí najviac po jednom
    prechode na posúdenú kópiu). Testy `tests/test_r13_web_forged_deep_chain.py`
    a `tests/test_r13_phone_forged_deep_chain.py` (reálny server, reťaz 64
    priečinkov: online úprava, Keep, nová položka; Sub ostane vo Fin, úprava
    aj nová položka pod kľúčom Fin, Alice ich prečíta, Bob nie, nič sa
    nezahodí). Mutanty WB134 a PQ31 (hranica 2 prechodov).
  - B2 (x1, strata dát na desktope, existovalo na f9e3773): kontrola hĺbky
    pullu (`_audit_when_a_move_goes_too_deep`) rátala aj odmietnuté
    podvrhnuté presuny. Pri reťazi 63 priečinkov zmazala značku auditu a
    audit (`_audit_applied_writes`) súdil celý podvrhnutý stav servera od
    nuly: zmazal Sub a x člena aj všetkých 63 priečinkov
    (`removed_unauthorized=65`) a ďalší pull, bez záznamov o odmietnutí,
    vzal 61 podvrhnutých priečinkov na ich podvrhnutých miestach. Teraz
    kontrola hĺbky ráta len presuny, ktoré pull prijal, a audit každú kópiu,
    ktorú pull tu odmietol (tá istá verzia a obsah), súdi v strome, ktorý
    zariadenie drží (jeho riadok), a záznamy pullov o jej odmietnutí
    ponechá. Test `tests/test_r13_desktop_forged_deep_chain.py` (reálny
    server: reťaz 63 nič nezmaže a nič nepresunie; audit spustený pri
    odmietnutej reťazi nič nezmaže, ďalší pull nič nevezme a úprava x admina
    skončí po `--keep local` uložená vo Fin). Mutanty DS34 až DS36.
    Oprava bola neúplná (recenzia 5, B1 nižšie): audit stále mazal riadok
    kvôli kópii, ktorú zariadenie ešte nestiahlo.
  - B3: dve stráže recenzie 3 na telefóne nemali test. Keep zmazania, ktorého
    verziu servera telefón nedrží (bez hashu), sa na nej nepostaví (inak
    HTTP 426 pre celý push pri každom Sync), a zmazanie vo fronte riadku,
    ktorý server potvrdil, sa v hashi stavu počíta ako živá kópia (inak
    „STATE MISMATCH“ po pushi, ktorý server odmietne na tej istej
    sekvencii). Test `tests/test_r13_phone_delete_keep_review4.py` (reálny
    server, oba prípady skončia synchronizované a x zmazaný), mutanty PQ32 a
    PQ33.
- **Recenzia 5 balíka web-p7 (opravené):**
  - B1 (x1, strata dát na desktope, existovalo na f9e3773): audit
    (`_audit_applied_writes`) súdi celý stav servera od nuly a zmaže každý
    držaný riadok (aj jeho históriu), ktorého kópiu na serveri odmietne.
    Je pre kópie, ktoré použil starší klient: tam je držaný riadok presne
    tá kópia. Bokom však dal len kópiu, ktorú `REFUSED_COPIES_META` už
    zaznamenal, takže súdil aj podvrhnutú kópiu, ktorú zariadenie ešte
    nestiahlo. Carol (Fin len číta, v Ops píše) so serverom znova podpísala
    x admina na mieste a kópia prišla medzi stiahnutím delta pullu a
    snímkou auditu (súbežný commit; klamúci server ju môže dať len do
    snímky). Audit ju odmietol a zmazal vlastný x v1 admina na notebooku aj
    na desktope Alice; ďalší pull odmietnutie zaznamenal a x sa už nevrátil
    („Entry not found“). Netreba ani meniť značku auditu: stačí poctivý
    prijatý presun, ktorý ide príliš hlboko (Carol presunie Ops/F pod
    Ops/C1..C61 admina), audit sa spustí a zmazal x admina spolu s y (y
    právom). Teraz audit dá bokom aj kópiu, ktorú zariadenie nedrží (jeho
    riadok stojí na inej kópii: základ riadku vo fronte, inak verzia a
    hash riadku). Takú kópiu tu nikto nepoužil; posúdi ju ďalší delta pull
    ako každú inú. Čo použil starší klient, audit stále posúdi a odstráni,
    aj pod zmenou vo fronte (jej základ je tá kópia).
  - B2: kontrola hĺbky pullu ráta len presuny, ktoré pull prijal; presun
    zadržaný pod priečinkom, ktorý zariadenie nepozná, nepristane, takže
    audit nespustí (stráž commitu recenzie 4, teraz s testom).
  - Test `tests/test_r13_desktop_audit_copy_not_held.py` (reálny server):
    audit s kópiou Carol pred jeho snímkou na notebooku admina, na desktope
    Alice a so zmenou admina vo fronte nič nezmaže, x ostane čitateľný,
    ďalší pull kópiu Carol odmietne a úprava admina skončí uložená pod
    kľúčom Fin (Alice ju prečíta, Bob vlastným kľúčom Ops nie); audit po
    prijatom hlbokom presune F odstráni len y a x admina ponechá; podvrh,
    ktorý použil starší klient, audit odstráni aj so zmenou vo fronte;
    zadržaný presun G (61 priečinkov obsahu pod ním) pod dva nové
    zadržané priečinky audit nespustí a G ostane vo Fin. Mutanty DS37 až
    DS39 (DS38 je AD1 recenzie 5).
- **Recenzia 6 balíka web-p7 (opravené):**
  - B1: stráž auditu z recenzie 5 porovnáva [verziu, hash obsahu] držanej
    kópie s kópiou servera, no každý podvrh v testoch bol o verziu vyššie,
    takže porovnanie len verzie (AM3 recenzie 6) testy prežilo. Klamúci
    server však môže dať kópiu x, ktorú Carol znova podpísala na tej istej
    verzii (v1, nový obsah, nový commit): s porovnaním len verzie ju audit
    odmietne a zmaže vlastný x člena natrvalo (x1). Test
    `tests/test_r13_desktop_audit_copy_not_held.py` má teraz aj tento
    prípad (notebook admina, desktop Alice, zmena admina vo fronte): nič sa
    nezmaže, x v1 ostane čitateľný, ďalší pull kópiu odmietne
    (`REFUSED_COPIES_META` == [1, digest]) a úprava admina skončí uložená
    pod kľúčom Fin. Mutant DS40 (AM3) je zabitý; na 8b196c8 sú nové
    prípady červené (x zmazaný).
  - B2: obmedzenie „nový prehliadač alebo nové zariadenie“ bolo opísané
    príliš úzko a položka o členovi, ktorému admin vzal zápis, pripisovala
    podvrhu niečo, čo spôsobí aj samotné odobratie zápisu; obe opravené
    nižšie.
- **Recenzia 7 balíka web-p7 (opravené, pravidlo operátora):** druhá obeť
  P7, Alice, ktorá píše vo Fin a nie v Ops, keď Carol so serverom podvrhne
  presun jej vlastného priečinka S2 do Ops (a prípadne x2 pod kľúčom Ops).
  Server jej odmieta úpravu x2 pri každom pushi a rovnako S2 vrátený cez
  Keep: odchod z Ops potrebuje zápis v Ops (`move_refusal` jadra). Na
  telefóne ani na desktope nemala žiadnu cestu, ktorá skončí
  synchronizovaná:
  - B1 (telefón): Keep zaradil S2 vrátený do Fin, server ho odmietal,
    „Use the server's version“ dalo „2 conflict(s) not resolved“ a plný
    resync nechal S2 vo fronte a v konflikte natrvalo; bez Keep a s
    podvrhnutým x2 dávalo „Use the server's version“ KeepMineRequired
    dookola (B3). Tvrdenie „ak bol podvrhnutý len Sub, plný resync to
    ukončí“ prestalo platiť, len čo používateľ stlačil Keep.
  - B2 (desktop, nebolo popísané): `--keep local` uspel, potom server S2 aj
    x2 odmietal pri každom pushi a konflikt z `get_pull_conflicts()` zmizol
    (x2 ostal vo fronte, „no conflicts“); `--keep server` hádzal KeyError
    alebo „not one this device may take“; plný resync S2 znova zaradil
    (R16-N8 posiela vlastnú potvrdenú kópiu späť cez odmietnutú, aj keď
    ju denník tomuto účtu nedovolí: príčina už na f9e3773) a pri
    podvrhnutom x2 nechal ukázanú neodoslanú úpravu „alice-desk“ mimo
    fronty.
  - B3 (telefón): člen, ktorému admin vzal zápis, kým mal zmenu vo fronte,
    dostával „N conflict(s) not resolved“ navždy.
  - Oprava (zvolená používateľom, nič nenasleduje podvrhnutý presun):
    - Každé zariadenie si odkladá riadok tak, ako bol v chvíli, keď sa
      jeho zápis zaradil do fronty (zápis sa zaraďuje pred zmenou riadku),
      kým zápis z fronty neodíde: desktop `src/sezam/vault/queued_base.py`
      (TEMP spúšťače pri každom otvorení, vo `vault_meta`, bez novej
      verzie schémy), telefón `mobile/lib/services/queued_base.dart`
      (nastavenie na riadok). Je to kópia, ktorú zariadenie držalo: kópia
      servera, ktorú prijalo, alebo jeho vlastná potvrdená. Vracia sa len
      vlastný skorší stav zariadenia, žiadnym dátam servera sa neverí.
      Oprava recenzie 8 (B1, nižšie): na desktope to platilo len do
      prvého rebase; odložená kópia je teraz posledná overená kópia, na
      ktorej zmena stojí, nie kópia z chvíle zaradenia.
    - „Use the server's version“ (telefón) a `conflicts resolve ID --keep
      server` (desktop) zmenu pod odmietnutou kópiou zahodia: najprv ju
      zapíšu do súboru (telefón: export ako pri plnom resyncu, desktop:
      kópia trezoru, ktorej cestu príkaz vypíše), potom zmena a každý
      priečinok, ktorý pre ňu vrátil Keep, prejde späť na kópiu odloženú
      pri zaradení (na desktope po recenzii 8 na poslednú overenú kópiu,
      na ktorej zmena stojí). Odmietnutá kópia servera sa nevezme nikdy. KeepMineRequired
      je preč (zmena sa dá vždy zahodiť); Keep ostáva pre toho, kto smie
      zapisovať v oboch stromoch (admin).
    - Desktop: zmena, ktorú `--keep local` vrátil a server ju (alebo
      priečinok vrátený pre ňu) odmietne znova, je znova konflikt
      (`kept_refused`), a ďalší `--keep local` ju odmietne s odkazom na
      `--keep server`.
    - Plný resync (oba): zmena vo fronte pod kópiou, ktorú pull odmietol,
      alebo nad vlastnou odmietnutou kópiou, sa pred posúdením vráti na
      odloženú kópiu (je v súbore, pravidlo b) a ostane, ako ju zariadenie
      drží, nezaradená. Desktop navyše nezaradí vlastnú kópiu (R16-N8), ak
      by ju presúval z tímového priečinka, v ktorom je kópia servera, a
      denník tomuto účtu zápis tam nedáva (`resend_refused`); kto smie
      zapisovať v oboch, pošle ju späť ako predtým.
  - Testy (reálny server): `tests/test_r13_desktop_member_drops_refused_change.py`
    ({zápis, odobratý zápis} × {len S2, S2 aj x2} × {`--keep server`,
    `--keep local` a potom `--keep server`, plný resync, `--keep local` a
    potom plný resync}; plný resync po zahodení; admin pri resyncu S2 vráti)
    a `tests/test_r13_phone_member_drops_refused_change.py` ({len S2, S2 aj
    x2} × {Keep najprv, nie} × {Use server, plný resync}; člen s odobratým
    zápisom; zmena bez odloženej kópie). Každá cesta skončí bez fronty, bez
    konfliktu, s čistým pushom a pullom, S2 vo Fin a x2 „a1“; na server od
    Alice nič nepríde (S2 ostane kópia Carol v Ops, x2 kópia servera) a Bob
    neprečíta nič od Alice. Existujúce testy, ktoré čakali KeepMineRequired
    alebo „--keep local“ v chybe, teraz overujú zahodenie (silnejší
    koncový stav). Mutanty DS41 až DS49 a PQ34 až PQ41 (PQ24, PQ29, PQ30 a
    WD5 až WD9, WD11 nasledujú nové riadky). Konflikt, ktorý dialóg
    telefónu ukázal a ktorý už vyriešilo zahodenie zmeny pod ním (S2 po
    x2), sa počíta ako vyriešený, nie ako dôvod na plný resync.
- **Recenzia 8 balíka web-p7 (opravené, desktop):** zahodenie zmeny
  (`--keep server` aj vrátenie pri plnom resyncu) vracalo kópiu z chvíle,
  keď sa zápis prvý raz zaradil do fronty. Spúšťač beží len pri vložení do
  fronty a rebase zápis zaraďuje znova cez INSERT OR IGNORE, takže
  odložená kópia nesledovala základ zmeny. Zahodenie potom vrátilo
  staršiu kópiu, než akú zariadenie medzitým prevzalo, zmazalo tieň
  konfliktu (`sync_conflicts`) s novšou kópiou a žiadny ďalší pull ju už
  nepriniesol: Alice ukazovala „a1“, server mal „admin-v2“, bez fronty a
  bez konfliktu, natrvalo (na fe49e21 to bolo zaseknuté, teraz falošne
  synchronizované). Telefón to robil správne (`takeServerVersion` vezme
  odloženú kópiu servera skôr).
  - Cesta (a), admin opraví: `--keep local` Alice server odmietne znova,
    potom admin (píše v oboch stromoch a S2 mal pred podvrhom) vráti S2 do
    Fin a upraví x2 („admin-v2“). Pull Alice dostal overenú kópiu ako tieň
    konfliktu; `get_pull_conflicts()` vypísal x2 dvakrát, `--keep server`
    išiel cestou pod odmietnutou kópiou, vrátil x2 v1 „a1“ a druhý záznam
    hodil KeyError.
  - Cesta (b), Keep pri poctivom konflikte, potom podvrh: Alice si
    ponechá úpravu nad poctivou v2 admina (rebase na v2), potom Carol so
    serverom podvrhne S2. `--keep server` aj plný resync skončili s x2 v1
    „a1“; poctivú v2 pull drží bokom pod podvrhnutým S2, takže ju neprinesie.
  - Cesta (c), rebase pullom: push „alice-lost“ prejde, odpoveď sa
    stratí, Alice upraví x2 znova a pull vezme jej vlastný zápis v2 za
    základ (adopt_as_base); potom podvrh a zahodenie vrátilo v1 „a1“.
  - Oprava: zahodenie vezme najprv overenú kópiu servera, ktorú pull pre
    zmenu drží teraz (tieň konfliktu, `queued_base.verified_copy`), ako
    telefón; inak odloženú kópiu. Rebase na overenú kópiu servera (Keep
    nad tieňom v `resolve_conflict`, prevzatie stiahnutej kópie za základ v
    `sync_apply`) z nej urobí odloženú kópiu (`queued_base.follow`). Rebase
    na kópiu, ktorú pull odmietol (R18-H3, zozbieraný tombstone), nie:
    ostane staršia overená. Zmena s tieňom aj poznámkou sa vypíše raz (ako
    konflikt pullu); `--keep server` ju zahodí cez `drop_change` (najprv
    súbor, potom tieň, zmena aj priečinky vrátené cez Keep naraz),
    `--keep local` urobí bežný rebase na tieň. Plný resync nechá riadok,
    ktorý vrátil a ktorého kópiu servera snímka odmieta (denník alebo
    odmietnutý priečinok nad ním), tak, ako ho zariadenie drží, nezaradený
    (`drop_refused.kept_put_back`): je to overená kópia, na ktorej zmena
    stála; bez toho by x2 zo zariadenia zmizol. Odmietnutá kópia sa
    nevezme nikdy a nič navyše sa neodošle.
  - Testy (reálny server, `tests/test_r13_desktop_drop_follows_base.py`):
    (a) {len S2, S2 aj x2} × {`--keep server`, plný resync} a plný resync
    pred pullom opravy; (b) {len S2, S2 aj x2} × {`--keep server`, plný
    resync}; (c) {`--keep server`, plný resync}. Každá cesta skončí s x2 =
    poctivá kópia servera (ukázaná aj prečítaná), S2 vo Fin, bez fronty,
    bez konfliktu, s dvoma čistými synchronizáciami; od Alice na server nič
    nepríde a Bob nič od nej neprečíta. Mutanty DS52 až DS59 (DS49
    nasleduje zmenený riadok).
  - B2 recenzie 8, dve stráže vrátenia pri plnom resyncu bez testu
    (`tests/test_r13_desktop_resync_unpushed_below_refused.py`, mutanty
    DS50 a DS51): úprava x2, ktorú Alice nikdy neposlala (žiadna poznámka
    pushu), a potom plný resync. Keď Carol x2 znova podpíše na mieste (S2
    poctivý), vráti sa x2 pre vlastnú odmietnutú kópiu; keď je podvrhnutý
    S2, vráti sa pre odmietnutý priečinok nad ním. Bez ktorejkoľvek
    podmienky x2 zo zariadenia zmizol. Teraz obe skončia s x2 „a1“,
    synchronizované; pri podpise na mieste ide jej vlastná potvrdená kópia
    „a1“ späť cez kópiu Carol (R16-N8), pri podvrhnutom S2 sa nepošle nič.
  - B1 a B2 recenzie 9, dve ďalšie stráže zahodenia bez testu
    (`tests/test_r13_desktop_drop_guards_review9.py`, mutanty DS60 a DS61,
    reálny server, {len S2, S2 aj x2}): `--keep local` konfliktu, ktorý sa
    po oprave admina vypíše raz, je bežný rebase, nie zahodenie (bez
    `keep == "server"` sa úprava Alice ticho zahodila do súboru); plný
    resync pri otvorenom poctivom konflikte a potom podvrhu vráti x2 na
    tieň „admin-v2“ (bez `verified_copy` na v1 „a1“, falošne
    synchronizovaná navždy), `--keep server` rovnako. Filter vrátenia pri
    resyncu sa tiež pýta `verified_copy` (N2 recenzie 9, mutant DS62): zmena
    zaradená starším Sezamom (bez odloženej kópie) s otvoreným konfliktom
    sa vráti na tieň; s `copy_of` ukázala neodoslanú úpravu bez fronty.
- **Ostáva:**
  - Plný resync po podvrhnutom presune priečinka (recenzie 8 a 9, rovnako
    na f9e3773, patrí k R6Q nižšie; podľa D4 neblokuje, ďalšia verzia):
    resync zo zariadenia zahodí podvrhnutý priečinok a každú položku v ňom,
    ktorej posledná kópia nie je vlastná kópia tohto zariadenia (R16-N8
    drží len vlastné potvrdené kópie; sonda `test_resync_no_edit` recenzie
    8, `test_rv9_resync_drops_admins_item` recenzie 9: „Entry not found“).
    Ďalšie pully potom vezmú podvrhnutý presun (R6Q), pri podvrhnutej
    položke kópiu Carol, ktorú Alice neotvorí (TeamKeyRefused); zariadenie
    je tak v stave člena, ktorý prvý raz synchronizuje po podvrhu. Vedie sem
    aj správa `drop_change` pre zmenu zaradenú starším Sezamom (`sezam pull
    --full-resync`). Ďalší resync, pull, Keep ani Use server to nevrátia
    (nič sa nevypíše), no Alice má cestu späť sama, preto podľa D4
    neblokuje: resync najprv uloží trezor do súboru (cestu vypíše), a keď
    server prestane klamať (jeho podvrhy ostanú uložené), `sezam restore`
    toho súboru vráti Sub vo Fin aj čitateľný x; Alice skončí
    synchronizovaná ako zariadenie admina a ďalšie pully podvrhnutý presun
    nevezmú (`test_after_a_full_resync_below_a_forged_folder_the_saved_copy_brings_sub_and_x_back`
    v `tests/test_r13_desktop_drop_guards_review9.py`). Aj keď admin (píše
    v oboch stromoch) upraví svoju položku a ponechá svoju kópiu, obyčajné
    pully jej vrátia priečinok aj položku vo Fin (sonda revízie 9 balíka,
    `test_n1[repair]`). Ďalšia verzia: plný resync nemá zahodiť overenú
    kópiu priečinka spred podvrhu (dnes treba `sezam restore`); uzavrie to
    podpísaná história, ako R6Q.
  - Zmena zaradená starším Sezamom nemá odloženú kópiu. Telefón ju cez
    „Use the server's version“ nezahodí (zahodená tak, ako je, by zmenila
    stav, ktorý checkpoint na tej istej sekvencii počíta: STATE MISMATCH) a
    aplikácia ponúkne plný resync: položka bez kópie potom z telefónu odíde
    (jej zmena je v súbore exportu), kým ju pull neprinesie v kópii, ktorú
    prijme. Desktop takú zmenu tiež nezahodí a odkáže na plný resync, ktorý
    ju však spracuje ako pred touto opravou (pri podvrhnutom x2 môže ukázať
    neodoslanú úpravu mimo fronty), okrem zmeny s otvoreným konfliktom: tá
    sa vráti na jeho tieň (DS62). Priečinok bez nej
    ostane, ako ho zariadenie drží, nezaradený: keď ho potom admin naozaj
    vráti na tej istej verzii, zariadenie ohlási equivocation a ponechá
    svoju kópiu (rovnaký obsah a rodič) do ďalšej zmeny priečinka (telefón
    po plnom resyncu; desktop ho nechá ako predtým).
  - Zahodenie zmeny na desktope vráti aj každý priečinok, ktorý pre ňu
    vrátil `--keep local`, takže aj premenovanie toho priečinka, ak ho
    používateľ medzitým zaradil (N3 recenzie 8): je v uloženom súbore,
    ale príkaz vypíše len zahodenú zmenu. Telefón vracia S2 a x2 v dvoch
    transakciách (N4 recenzie 8): pád medzi nimi nechá S2 vrátený a x2 vo
    fronte; x2 sa potom vypíše znova a dá sa zahodiť (nič sa nestratí).
  - Zahodenie na webe (N1 recenzie 7, len zobrazenie): po „Use the server's
    version“ ukáže stránka zahodenú hodnotu, kým sa neobnoví; skončí
    synchronizovaná a nič neunikne.
  - Každé zariadenie, ktoré nedrží kópiu priečinka spred podvrhu, nemá s
    čím porovnať: nový prehliadač (bez checkpointu), nové zariadenie, plný
    resync, ktorý používateľ spustí sám, ale aj zariadenie synchronizované
    celý čas, ktoré poctivú kópiu nestiahlo skôr, než ju server podvrhol
    (okno je čas, keď bolo zariadenie offline cez poctivý zápis aj
    podvrh); notebook admina nevynímajúc. Podvrhnutý presun od člena,
    ktorý píše v cieľovom strome, tam vyzerá ako jeho vlastný priečinok
    (desktop, web aj telefón). Sonda R6Q recenzie 6
    (`test_r6q_device_that_missed_the_honest_copy`, rovnako na f9e3773 aj v
    tomto balíku): Alice vytvorí S2 vo Fin s položkou x2, Carol (Fin číta,
    v Ops píše) so serverom podvrhne presun S2 do Ops. Notebook admina,
    synchronizovaný celý čas, no S2 v1 nikdy nestiahol, vezme S2 v Ops a
    jeho nová položka z v S2 ide pod kľúčom Ops: Bob ju prečíta („admin-z“,
    únik) a Alice, ktorá vo Fin píše, dostane KeyError (vymknutá z
    položky, ktorá patrí do jej stromu). Admin nevidí nič na vyriešenie
    (žiadny konflikt), takže ani Keep, na ktorý čaká Alice (nižšie), nemusí
    prísť. Bez podpísanej histórie (poslednej poctivej kópie, ktorú server
    nevie zatajiť) to klient uzavrieť nevie. Podľa D4 (časť „Triedenie
    nálezov pre vydanie“ na konci) to vydanie neblokuje: treba klamúci
    server spolu so zlomyseľným členom, ktorý v cieľovom strome píše; čo
    už bolo zapísané, ostane pod kľúčom Fin, a pod kľúčom Ops ide len to,
    čo používateľ zapíše do priečinka, ktorý mu aplikácia ukazuje v Ops.
    Pôvodne tu stálo aj, že poctivé zariadenia presun odmietnu. To platí,
    len kým ho nepodpíše admin: nové zariadenie to pri re-keyi Ops alebo
    úprave S2 urobí, a potom ho prijmú všetky. Do opravy „Podvrhnutý presun
    podpísaný novým zariadením admina“ (nižšie) tak unikli aj staré položky.
    Ďalšia verzia:
    podpísaná história objektov v jadre a na serveri. Audit desktopu ho už
    nevynúti (recenzia 5: audit nezmaže riadok kvôli kópii, ktorú pull
    odmietol, ani kvôli kópii, ktorú zariadenie nedrží).
  - Databáza, ktorú synchronizoval starší klient (pred kontrolou H4) a
    ktorá použila podvrhnutú kópiu existujúcej poctivej položky (podpis na
    mieste): audit položku zmaže, lebo poslednú poctivú kópiu nedrží ani
    server. Týka sa len databáz zo starších klientov; súčasný klient takú
    kópiu nepoužije. Naopak klamúci server môže starší podvrh v takej
    databáze udržať: vynechá ho zo snímky auditu (šlo to už na f9e3773,
    snímka nemá overený hash stavu) alebo dá inú podpísanú kópiu tej
    položky (recenzia 6, N1).
  - Každý pull môže teraz stáť jedno posúdenie jadrom na odmietnutú kópiu
    (recenzia 5, N1): klamúci server môže veľký trezor spomaliť.
  - Člen bez práva zápisu do Ops (Alice) pri P7 (recenzia 7, opravené
    vyššie): jej zmenu server neprijme (súdi vo svojom podvrhnutom strome a
    klient ho k zápisu donútiť nemôže), no Alice ju zahodí sama a skončí
    synchronizovaná (zmena v súbore, S2 vo Fin, x2 kópia, ktorú držala). Jej
    úprava sa dostane na server až po Keep admina, ktorý ani nemusí prísť
    (sonda R6Q, prvá položka); to je obmedzenie R6Q, nie čakanie bez cesty
    von. Rovnako člen, ktorému admin vzal zápis, kým mal zmenu vo fronte
    (telefón: plný resync teraz skončí synchronizovaný, S2 ostane vo Fin a
    x2 je kópia servera; R13 phone-demote).
  - Telefón po odobratí zápisu, bez akéhokoľvek podvrhu (recenzia 6, N2;
    existovalo už na f9e3773): opravené v jadre pre všetkých klientov,
    pozri „Opravené: člen znížený na čitateľa nestratí, čo zapísal“
    (R13 phone-demote).
  - Desktop člena (nájdené pri sonde B4 recenzie 3, nie je v tomto balíku):
    keď desktop Alice stiahne naraz Sub, ktorý Carol znova podpísala na
    mieste, a poctivú úpravu x od admina pod ním, ukáže x v1 (sonda; pull
    odmieta aj to, čo je pod odmietnutou kópiou priečinka, ako
    `unauthorized_writes` s below_refused). Či ju neskorší pull vezme,
    sonda neoverila; po Keep admina (Sub vrátený) ju Alice prečíta. Web to
    rieši výmenou odmietnutej kópie za prijatú a novým posúdením, telefón
    teraz tiež (B4); desktop potrebuje to isté. Podľa D4 neblokuje: treba
    klamúci server so zlomyseľným členom, nič sa nestratí ani neunikne
    (úprava admina je na serveri a Alice ju prečíta po Keep admina), len
    desktop Alice ukazuje staršiu kópiu, kým podvrh stojí. Ďalšia verzia.

### Integrácia int7 (int7-fix: čo recenzenti balíka nespustili)

- **Nález**: celá sada na f9e3773 (balík N4 na r13fix 8d7f1a7) mala 6
  zlyhaní. Päť testov, ktoré vyberajú `reconcileWebDirtyState` a
  `pushEncryptedVaultObjectLocked` po mene do holého JS kontextu, padlo na
  „ReferenceError: webObjectVersion is not defined“ (revízia 6 pridala
  `webObjectVersion` a konštantu `WEB_MAX_OBJECT_VERSION`, ale nie do
  `HELPERS` v `tests/test_review_web.py`). Aj
  `test_its_conflict_is_not_cleared_by_the_accepted_push` ({'conflict':
  False}) bola tá istá chyba harnessu, nie zmena správania: výnimka padla
  pred zápisom konfliktu; s pomocníkom test prejde bez zmeny. Šieste:
  ráčna `swallowing_catch_js` povolila 34 > strop 32 z review 10, lebo
  balík zaregistroval dve prehĺtajúce výnimky (`openWebCopyOrNull`,
  `webRebaseWriteKey`).
- **Oprava**: harness dostal `webObjectVersion` a `HELPER_CONSTANTS`
  (`WEB_MAX_OBJECT_VERSION`). V `web/static/js/app.js` oba pokusy berú
  ako „nie“ len vlastný výsledok: `openWebCopyOrNull` vráti null pre
  kópiu, ktorá sa kľúčmi neotvorí (aj TypeError libsodium pri príliš krátkom
  šifrovanom texte) a pre kópiu zapečatenú správnym kľúčom, ktorej text nie
  je JSON (SyntaxError) alebo je kratší než jeho rámec (RangeError): to môže
  zapečatiť člen s právom zápisu a pull by inak padal pri každom pokuse.
  Vyhodí len `ReferenceError` (meno, ktoré stránka nedefinuje; jediná trieda,
  ktorú dáta kópie nespôsobia), pri oboch volaniach (s `whole` aj bez);
  iná chyba stránky ostáva null, teda konflikt ostane (zlyhá bezpečne);
  `webRebaseWriteKey` vráti null len keď stránka kľúč teraz nevie určiť
  (`webWriteKeyUnknown`: `teamLogRefused`, `folderKeyFromFuture`, alebo
  `folderKeyUnknown`, ktorým `resolveInheritedPersonalDekId` označí
  nezobrazený priečinok, vlastný nečitateľný, chýbajúci kľúč osobného
  priečinka a cyklus), inak chybu vyhodí ako push. Obe výnimky z registra
  `docs/METRICS_RATCHET.json` zmizli (povolené 32). Test
  `tests/test_r13_web_rebase_trials_throw_page_faults.py`, mutanty IF1-IF14.

### Integrácia int8 (int8-fix: čo recenzenti balíka d15-tl nespustili)

- **Nález 1**: `tests/test_core_ratchet.py::test_no_side_writes_a_core_rule_again`
  padol na „web/static/js/app.js: canonical (team_log_canonical)“. Balík
  d15-tl porovnával v `handleModalSave` kópiu pred pullom a po ňom vlastnou
  funkciou `canonical` (kľúče v poradí, potom `JSON.stringify`), ktorá
  nesie meno pravidla jadra a jadro nevolá.
- **Oprava 1**: porovnanie berie `webCanonicalContent`, ktorým stránka už
  porovnáva kópie pri rebase (`webCopiesHoldTheSameContent`, N4); vlastná
  kópia zmizla. Pre hodnoty z `JSON.parse` (dešifrované a overené kópie
  stránky, bez `undefined`, dátumov a funkcií) dávajú obe funkcie rovnakú
  rovnosť, takže správanie d15-tl ostáva (testy
  `tests/test_r13_web_edit_after_rekey_landed.py`, mutanty DW1-DW10; texty
  DW3 a DW7 idú za novým riadkom, mutácia je tá istá).
- **Nález 2**: `tests/test_unsigned_fields.py::test_every_field_a_client_reads_is_classified_for_that_client`
  padol na „read by web, not classified“ pre `UserInfo.created_at`,
  `ShareInfo.created_at` a `OrgRecoveryStatusResponse.created_at`. Skener
  hľadá v zdrojoch webu `.created_at` alebo `['created_at'`; jediný výskyt je
  zoznam `['created_at', 'modified_at']` v `handleModalSave` (d15-tl recenzia
  2): časy, ktoré desktop pri novom zapečatení zapíše do vlastného obsahu
  dešifrovanej položky (`storedPayload` kópie pred pullom a po ňom).
  Odpoveď servera stránka nečíta: zoznam používateľov, zdieľaní ani stav
  obnovy organizácie žiadny `created_at` neukazuje a `PullObject` také pole
  nemá.
- **Oprava 2**: `server/app/unsigned_fields.py` zaraďuje tieto tri mená pre
  web ako UNREAD s týmto dôvodom (ako `PullObject.modified_at`: meno poľa
  dešifrovanej položky, nie servera). Nijaký údaj servera nedostal dôveru a
  `KNOWN_CLIENT_DECIDES` ostáva prázdne.
- Poradie kľúčov v `webCanonicalContent`, na ktorom stoja obe porovnania
  kópií (rebase aj uloženie po pulle), nepripínal žiadny test (mutant IG1
  prežil testy d15-tl aj rebase), ani poradie zoznamu (IG2). Pripína ich
  `tests/test_r13_web_canonical_content.py`.
- **Nález 3**: mutanty d15-tl DW7, DW8 a DW9 (normalizácia
  `asStored`: `sort_order` 0, časy nového zapečatenia) na integrácii
  prežili už na 94d4098, nielen tu. Na r13fix 8d7f1a7, kde balík vznikol,
  desktop pri re-key zapisoval položku cez svoj model; N4 recenzia 2 B1
  (800ec86) to zmenila: re-key zapečatí presne otvorené bajty. Normalizácia
  tak ostala len pre re-key staršieho desktopu, a ten žiadny test nerobil.
  Test `test_an_older_desktops_rekey_through_its_model_is_no_change`
  (v `tests/test_r13_web_edit_after_rekey_landed.py`) taký re-key napodobní
  (šifrovanie re-key ide cez `EntryMeta`/`EntryData`, ako pred 800ec86) a
  DW7-DW9 opäť zabije; správanie d15-tl sa nemení.

### Integrácia int9 (int9-fix: d15-sa a web-p7 spolu)

- **Nález**: na 6c7ecad padol
  `tests/test_r13_d15_sa_web_lost_rekey.py::test_a_new_tab_revoking_again_keeps_what_the_lost_re_key_sealed`
  (položka na serveri ostala zapečatená stratenou K2, nie novou K3); na
  pre-webp7 prechádza. Bisect: prvý zlý commit je de1d9f1 (web-p7). Oba
  balíky prešli samostatne.
- **Príčina**: d15-sa (recenzia 5 B2) zapečatí v re-key stránky
  (`buildWebRekeyBatch`) znova aj kópie, ktoré tento účet zapečatil vlastným
  strateným nástupcom starého kľúča (K2, záznamy zobral server so stratou
  logu). Hľadal ich v `state.syncObjects`. web-p7 také kópie (log K2 nepozná,
  `by_team_log`) drží oddelene v `state.refusedCopies` a v
  `state.syncObjects` ostáva kópia prevzatá predtým, alebo žiadna (nová
  karta). Re-key tak stratenú kópiu nevidel:
  - nová karta: položka ostala na K2 navždy, Bob (čitateľ) ju na desktope
    ani na telefóne (aj po plnom resyncu) nečítal (x1);
  - karta otvorená od pred strateným odobratím (prevzala položku pod K1):
    zapečatila znova prevzatú kópiu na jej verzii, server dávku odmietol
    („Atomic batch conflict“) pri každom pokuse; stránka Carol odobrať
    nevedela a Carol držala K1, kým stratený re-key nevrátil desktop účtu.
- **Oprava** (`web/static/js/app.js`, `buildWebRekeyBatch`): vlastná stratená
  kópia, ktorú odmietol log (`byTeamLog`, nie náhrobok, tá istá podmienka
  `lostCopy` ako d15-sa: kľúč je dokázaný nástupca, podpis tohto účtu, nie
  pod priečinkom zadržaným kontrolou autority), je kópia servera a zapečatí
  sa znova namiesto prevzatej kópie. Žiadna iná odmietnutá kópia (člena, pod
  zadržaným priečinkom, náhrobok, odmietnutá z iného dôvodu než logom,
  vlastná pod starým kľúčom) prevzatú kópiu nenahradí, takže pravidlo
  web-p7 (odmietnutá kópia neriadi kľúč, strom ani podpis) platí ďalej.
- Desktop a telefón: rovnaký scenár (opätovné odobratie z desktopu po
  vrátení kratšej kópie logu, s vrátením strateného re-key aj bez neho)
  skončí dobre: položka pod aktuálnym kľúčom, Bob číta, Carol nič aktuálne
  nedrží. Telefón členov neodoberá; ako čitateľ (Bob) po oprave položku
  vidí (pull, plný resync), pred ňou ju pri novej karte stratil.
- Testy: `tests/test_r13_int9_web_lost_rekey_refused_apart.py` (pravidlo
  po jednotkách; stará karta a telefón čitateľa na skutočnom serveri).
  Mutanty IH1-IH5.
- **Revízia 1** (recenzia 1 B1, B2, N1): re-key stránky už nikdy
  nezapečatí prevzatú kópiu na verzii, ktorú server nedrží. Ak je kópia
  servera odmietnutá a oddelená (web-p7) a nie je to vlastná stratená kópia:
  - B1 (poctivý server, stratená odpoveď a log): Bob (zápis) upravil svoju
    položku pod K2; log K2 stratil. Stará karta (aj po načítaní s
    IndexedDB) pečatila prevzatú v1 na báze v1, server držal v3: „Atomic
    batch conflict“ navždy, Carol ostala členkou (regresia voči
    pre-webp7). Odmietnutá kópia pod iným kľúčom toho istého priečinka (jeho
    kľúčový objekt menuje priečinok) sa nechá tak, ako pred web-p7: prepísať
    ju by stratilo Bobov zápis. Tak isto kópia odmietnutá z iného dôvodu než
    logom, alebo bez voľnej verzie.
  - B2 (falšovaný presun web-p7: Carol so serverom presunula Sub a x do
    Ops): prevzatá kópia sa zapíše späť o verziu nad odmietnutou kópiou, na
    jej báze, pod novým kľúčom (ako `restoreRefusedFoldersAbove` a
    desktop). Sub je znova vo Fin, podpísaný adminom, Carol odobratá.
    Odmietnutá kópia dáva len verziu a hash (bázu, ktorú server kontroluje),
    nikdy kľúč, strom ani obsah.
  - Ostáva otvorené (pred touto opravou, na smerovanie): R1, Bobov zápis pod
    K2 ostane pod K2 (nová karta aj stará karta; Bob ho po odobratí
    nečíta; desktop bez vrátenia strateného re-key ho prepíše); R2, nová
    karta, ktorá odoberá falšovateľa, falšovaný presun podpíše ako admin.
  - Testy: `tests/test_r13_int9_rekey_over_a_refused_copy.py` (pravidlo po
    jednotkách; stará karta a stará karta po načítaní na skutočnom serveri
    pre B1 aj B2). Mutanty IH6-IH16. Filter, ktorý vynechal prevzatú kópiu
    vlastnej stratenej kópie, je preč (pravidlo B1 ju nechá tak), s ním
    mutant IH5.
- **Revízia 2** (recenzia 2 B1, N1, N2): späť sa zapíše len kópia
  odmietnutá natrvalo, teda podpísaná členom, ktorého stránka práve odoberá,
  alebo členom, ktorého log drží ako odobratého (ako desktopový
  `refused_for_good`). Log, ktorý poctivý server stratil (alebo zadržal jeho
  koniec), odmietne aj skutočný zápis člena: Dave (zápis vo F, v strateném
  logu aj zápis v Ops) presunul Sub do Ops a upravil x; telefón vrátil
  kratšiu kópiu logu. Revízia 1 v starej karte (aj po načítaní) zapísala Sub
  a x späť do F s obsahom „v1“, podpísané adminom, a Daveova úprava sa
  stratila na každom zariadení (x1). Každá iná odmietnutá kópia sa nechá
  tak, ako pred web-p7 a v novej karte; nič sa na jej starej báze nestavia,
  takže dávka prejde (žiadne zablokovanie). Výnimka „pod iným kľúčom toho
  istého priečinka“ je preč: Bobov zápis pod K2 chráni podpis (Bob ostáva),
  a falšovateľ si už kľúčom v hlavičke nevyberie vetvu (N1). S ňou sú preč
  mutanty IH8-IH11 (IH9 aj s nepresným popisom, N2).
  - Testy: `tests/test_r13_int9_rekey_leaves_a_real_move.py` (stará karta a
    stará karta po načítaní na skutočnom serveri), nové jednotkové varianty
    v `tests/test_r13_int9_rekey_over_a_refused_copy.py`. Mutanty IH17-IH21.
  - Ostáva otvorené (pred touto opravou, na smerovanie s R1): R3, desktop,
    ktorý log stratil alebo ho drží celý, zapečatí svoju kópiu nad
    odmietnutou kópiou bez kontroly `refused_for_good`
    (`sync_rekey.onto_refused_copy` pri odobratí z desktopu, rovnako na
    da5fa61, 6c7ecad aj bfc33ec; laptop pri ďalšom sync po odobratí zo
    stránky zapíše prevzatý Sub späť do F, rovnako na da5fa61 a v novej
    karte).

## Opravené: telefón nestratí kľúč pri plnom resyncu (R1 na telefóne, plán 3.7/WP10, review C11)

Telefón skladal kľúče pri každom načítaní len zo zrkadla (`vault_objects`:
riadky `dek`, archívy, obálky) a plný resync
(`DatabaseService.replaceSnapshotAndCommitCheckpoint`) zmazal všetky jeho
riadky. Keď server stratil obálku (obnova, reseed bez nej) a denník členovi
priečinok stále dával, po plnom resyncu telefón priečinok neprečítal už
nikdy (x1).

Telefón má teraz append-only tabuľku `key_store` (schéma databázy 11,
`mobile/lib/services/key_store.dart`) s pravidlami desktopu:
- riadok má rovnaký formát ako na desktope (XChaCha20-Poly1305 pod
  podkľúčom KEK, AAD viaže id, `kek_id`, zdroj a väzbu na záznam
  `folder.key`, `key_mac`); spúšťače odmietnu DELETE, INSERT OR REPLACE,
  druhý prvý riadok pod tým istým id a každú zmenu okrem obalu, a obal
  zmení len prebalenie (povolenka v tabuľke `key_store_rewrap` existuje
  len vnútri jeho transakcie);
- plní sa len na zapisovacích cestách (`VaultService.keepAllOpenable`): na
  konci každého pullu, pred plným resyncom, pred zmenou KEK alebo identity
  (`rekeyLocalVault`: prevzatie zmeny hesla, rotácie, adopcie) a pred
  forget-pin; nikdy pri odomknutí ani čítaní; ukladá to, čo zrkadlo otvorí
  pod tými istými kontrolami ako `_loadDEKs`;
- `_loadDEKs` po zrkadle otvorí z úložiska kľúč, ktorý zrkadlo už neotvorí;
  či smie, rozhodne pri každom načítaní jadro (`held_key_use`, INV-9) podľa
  dôveryhodného denníka (`may_use` = denník dovoľuje účtu kľúč držať) a väzby;
  sporný kľúč (dve rôzne kópie) sa z úložiska neotvorí; kým je denník
  odmietnutý (INV-7), úložisko nedá nič (bez denníka jadro otvorí každý
  neviazaný riadok a ten môže byť tímový kľúč: vlastný kľúč uložený skôr, ako
  ho denník menoval, alebo kópia cudzieho kľúča pod vlastným KEK, C5a;
  zoznam kľúčov odmietnutého denníka sa skladá zo zrkadla a z kópie, ktorá
  pri `local_damaged` nemusí ísť prečítať); osobné kľúče sa vtedy otvárajú
  zo zrkadla a úložisko slúži znova po ceste von;
- kľúč, ktorý otvorí riadok `dek` pod vlastným KEK aj obálka denníka, sa
  uloží ako `envelope` viazaný na záznam denníka; kópia cudzieho kľúča len
  pod vlastným KEK sa uloží neviazaná a pod denníkom, ktorý menuje iného
  autora, je inertná (C5a);
- zmena hesla ho prebalí v tej istej transakcii ako riadky `dek` (D2,
  `applyLocalRekey`); staré heslo neotvorí nič; prevzatie zmeny hesla
  z iného zariadenia ho prebalí aj na telefóne bez vlastného riadku `dek`,
  keď je predchádzajúce heslo alebo KEK po ruke
  (`SyncService.keptKeysBehind`); import `.sezam-key` s iným KEK presunie
  trezor cez `rekeyLocalVault` vždy, keď sa KEK mení, aj bez vlastného
  riadku `dek` (review 2 balíka, B1: predtým úložisko ostalo pod starým
  KEK, pod novým bolo inertné a najbližšie uloženie dalo do karantény práve
  kľúče, ktoré držalo; po strate obálky na serveri x1); každá zmena KEK na
  telefóne ide cez `rekeyLocalVault` (zmena hesla na telefóne a prevzatie
  zmeny z iného zariadenia, odomknutie s predchádzajúcim heslom, obnova
  cez heslo, pripojenie tej istej identity, nové zaradenie cez QR do toho
  istého účtu, import zálohy);
- pečatí sa stále len aktuálnym kľúčom priečinka z denníka
  (`resolveWriteDekId`); člen, ktorému admin prístup odobral, kľúč na
  telefóne ponechá (D3), ale ten nič neotvorí ani nezapečatí.
Povýšenie 10 → 11 pridá len tabuľku a spúšťače (v transakcii otvorenia);
iné verzie sa odmietajú ako doteraz. Testy:
`tests/test_r13_phone_key_store.py` (skutočný server; aj telefón, ktorý
prišiel na túto verziu po pulle, keď je úložisko prázdne) a
`mobile/test/key_store_test.dart`, mutanty KP1 až KP18.

Ostáva (telefón):
- Na telefóne nie je zdroj `created`: nový kľúč sa uloží ako `kek` na konci
  najbližšieho pullu alebo pred plným resyncom (riadok `dek` je v zrkadle
  hneď). Väzba sa zapíše len pri uložení (telefón nerobí „bind once“):
  vlastný kľúč uložený pred tým, ako ho denník menoval, otvára jadro podľa
  pravidla vlastného autora (C5a).
- Uloženie pred zmenou hesla alebo identity prebehne len pri odomknutom
  trezore (prevzatie pri odomykaní novým heslom ho nemá); pri úplnom
  úložisku je bez účinku (preto nemá vlastný mutant, ako XJ až XR na
  desktope; ani podmienka `!keysKept` v `_rekeyLocalVault`, ktorú bez
  kontrolného bodu a bez nastavení na presun nedosiahne žiadna testovaná
  cesta).
- Kým je denník odmietnutý, uložené kľúče sa nepoužijú vôbec, ani osobné:
  osobný priečinok, ktorého riadok `dek` server stratil, telefón prečíta až
  po ceste von (kópia denníka načítaná znova alebo forget-pin). Nič sa
  pritom nezmaže.
- Telefón pýta jadro s `may_use` = `mayHoldKey`; desktop pridáva aj
  `may_open_superseded`. Zrkadlo telefónu nahradenú generáciu neotváralo
  ani predtým, takže úložisko jej nepomôže (nie je to regresia).
- Kópia cudzieho tímového kľúča pod vlastným KEK (C5a, neviazaná) sa bez
  denníka (po forget-pin) otvorí ako osobný kľúč, rovnako ako jej riadok
  `dek` v zrkadle; viazané tímové kľúče zostanú inertné (D4). Pri pripojení cez QR (`.before-join`) ide
  úložisko so starým súborom bokom ako doteraz.
- Konflikt dvoch kľúčov sa len zapíše (`key_store_conflicts`); telefón ho
  zatiaľ neukazuje ako stav s cestou von.
- Zmena KEK, ktorá by úložisko neprebalila, sa neprejaví chybou, ale
  karanténou: riadky pod starým KEK sa pod novým neotvoria, `keepKey` ich
  nevie porovnať s tým istým kľúčom, uloží ho znova ako druhý riadok
  a keďže starý riadok zodpovedá denníku, nový ide do karantény (tak ako na
  desktope, C7). Preto každá zmena KEK musí ísť cez `rekeyLocalVault`
  (`_rekeyLocalVault` prebalí úložisko vždy, keď má riadky); nová cesta,
  ktorá mení soľ alebo keypair bez neho, by bola x1. Úložisko pod KEK, ktorý
  žiadne heslo neodvodí, nezamkne telefón: odomknutie bez predchádzajúceho
  hesla ho nepresúva (mutant KP18). QR zaradenie do iného účtu bez vlastného
  riadku `dek` úložisko neprebalí: patrí inému účtu a jeho kľúče nový účet
  nepoužije.
- Stavový stroj kontroluje na telefóne len to, že úložisko rastie (riadky
  a ich MAC pod tým istým KEK sa nemenia); kontrolu „každý otvorený kľúč je
  uložený“ (háčik `unlock_dek` desktopu) telefón nemá.

## Opravené z hĺbkového testu v RC1

- Člen s právom zápisu mohol na desktope upraviť adminovu položku v tímovom
  priečinku. Server zmenu odmietal a nikdy neodišla
  (`tests/test_rc1_member_edits_admin_item.py`).

## Opravené z nočného behu 47257938954 (review 11)

- „A nevie dešifrovať“ (SecondAdminMachine): zariadenie prevzalo rotovanú
  identitu uprostred pullu. Model po prevzatí nepullol, `sezam pull` to robí.
  Po pulle zariadenie číta (`tests/property_seeds.txt`, R11-P0-6).
- Zmena z webu stratená bez konfliktu (TeamLogMachine, stateful-phone): na
  de4a889 červené, opravené pravidlom (b) v R11-P0-1 a P0-4
  (`test_sync_state_machine_phone_keeps_the_web_change`).

## Menšie veci z review 11 (časť 5.6), ktoré ostali

- `sealed.py` skúša pri tombstone najviac 256 verzií. Tombstone, ktorého
  verziu iné zariadenia po zmazaní zvýšili viac ako 255-krát, sa z koša
  neobnoví a jeho re-key sa neprebalí. Hranica obmedzuje počet pokusov
  o dešifrovanie pri verzii, ktorú posiela server. Oprava je zapísať do
  tombstone verziu, pri ktorej je zapečatený, a to mení formát objektu.
- `db.py` nastavuje adresáru so `sezam.db` práva 0700 pri každom otvorení,
  nielen pri vytvorení (len POSIX). Ak trezor leží v adresári, ktorý
  používateľ zdieľa so skupinou, Sezam mu práva potichu zmení. Review
  neuvádza, ktoré správanie chce, a na Windows sa to neprejaví.
- Server: kontrola cyklu pri presune priečinka (`_is_below`) stojí okolo
  3 ms na presunutý priečinok pod globálnym zámkom pushu (riadky už idú
  z cache, R17-N11). Push s tisíckami presunov drží zámok sekundy.
- Server: `_require_vouched` pri rotácii identity prechádza pod zámkom
  všetky objekty podpísané starým kľúčom (jedno volanie jadra na objekt,
  overenie podpisu pri tých, ktoré zoznamy nového kľúča nemenujú).
  Oba body serveru treba najprv zmerať na veľkom účte.

## Opravené: kľúč, ktorý drží iné zariadenie, je pomenované čakanie (plán WP6; d11-saq1)

d11-saq1 („B: push raised KeyError('DEK not found: <id>')“, SecondAdminMachine;
trieda x1: zariadenie nič neposlalo, kým používateľ iného zariadenia ručne
nespustil plný resync). Druhý admin m6 priečinky prekľúčoval, A ho odobral a
prekľúčoval ich na kľúče admina, server sa vrátil do zálohy a denník dostal
oba záznamy späť (INV-7); nové kľúče ostali len na A. B na starom denníku
spravil re-key po odovzdaní roly, denník ho odmietol (`folder_key_moved`) a
rebase dávky otváral jej staré kľúče, m6-ove: jeho obálky už neplatia a
archív, ktorý ich otvára, leží pod kľúčom, ktorý drží len A. Od plánu WP2
drží B m6-ove kľúče v `key_store`, takže samotný program už nepadal; zariadenie
bez kópie (trezor zo starej verzie) padalo ďalej. Teraz `unlock_dek`, keď
kľúč neotvorí nič (riadok, obálka, archív, `key_store`), vyhodí
`dek.KeyUnavailable(key, holders)` (podtrieda `KeyError`; pri staršej
generácii je `key` nástupca, ktorý chýba). Držiteľov určí potvrdený denník:
autor kľúča, ak je ešte aktívny, potom aktívni členovia, ktorým ho denník
dovoľuje držať. Je to „smie držať“, nie „drží“: člen, ktorého stav menuje,
kľúč nemusel nikdy dostať; odobraného člena nemenuje nikdy. Rebase dávky
ho mapuje na čakanie a dávku nechá tak, ako bola; neodoslaná zmena tohto
zariadenia pod takým kľúčom počká (nejde von pod kľúčom, ktorý tu nič
neotvorí). Obe čakania a čakanie R16-Z SM26c (`rekey_waiting_for_log_key`)
sú jedno rozhodnutie (`src/sezam/vault/key_wait.py`) a jeden stav
`waits_for_key_held_elsewhere` v `sezam status` s cestou von („synchronizuj
druhé zariadenie tohto účtu, ktoré ho drží“ / „člen X synchronizuje“). Push
to povie hneď, aj keď dávku vyrobil re-key po odovzdaní roly v tom istom
pushi, a čo je mimo čakajúcich priečinkov, odíde (`rekey_log_wait`, zo
súrodenca saq1). Stavový stroj v ustálení robí to, čo stav menuje: zariadenie
účtu, ktoré kľúč drží, synchronizuje (jeho plný resync pošle kľúč, ktorý
server stratil); kľúč, ktorý nedrží žiadne zariadenie účtu ani desktop
aktívneho člena (karanténna kópia sa nepočíta), je chyba x1. Test
`tests/test_rekey_rebase_waits_for_missing_key.py`, program
`SecondAdminMachine-r13-d11-saq1-rekey-waits-for-a-key-the-log-names`,
mutanty MK1 až MK16.

Otvorené (iné balíky):

- **Web v okne pred opätovným odoslaním kľúča** (balík web). Bez kroku
  ustálenia, ktorý hneď synchronizuje držiteľa, sa celý zaznamenaný program
  d11-saq1 zastaví na „W: … cannot be decrypted in the page“: stránka po
  obnovení denníka prestane ukazovať kópie pod kľúčom, ktorý denník nahradil,
  kým A nepošle svoj re-key znova. Sonda súrodenca (TeamLogMachine aj
  SecondAdminMachine, bez d11) padá rovnako aj na tomto strome.
- **C3: stratený kľúč sa posiela znova len plným resyncom držiteľa** (balík
  resend). Po obnove servera A pošle kľúč, ktorý server stratil, len vo
  svojom plnom resyncu a len kľúče, ktoré vyrobil tento účet
  (`_own_keys_the_log_names`). Od I11 pošle admin aj ich archívy a svoje
  staršie kľúče priečinka (`own_chains_lost`, nižšie). Od I15 aj
  nahradené kľúče, ktoré vyrobil bývalý admin a pod ktorými má archív.
  Zariadenie, ktoré starý kľúč nikdy neotvorilo (nový desktop účtu, člen),
  históriu pod ním (napr. zmazanie zapečatené m6-ovým kľúčom) neotvorí.
- **Chyba kryptografie zo zrkadla** (obálka alebo archív kľúč neotvorí a
  `key_store` ho nemá) ostáva `CryptoError`, nie `KeyUnavailable`: odpovedá
  na ňu ~27 obslúh, ktoré by inak zmenili cestu. V rebase dávky by to bol
  pád ako predtým; na tomto strome ho nevie vyvolať žiadny test (R1 kľúč
  drží).
- `sezam abandon-rekey` počas čakania vráti priečinky pod starý kľúč; kde ho
  vyrobil odobratý admin, zariadenie bez kópie ich neotvorí, kým držiteľ
  nesynchronizuje (stav to hovorí).
- Len desktop: web a telefón `KeyUnavailable` ani tento stav nemajú (WP8,
  WP10).

## Opravené: člen znížený na čitateľa nestratí, čo zapísal (R13 phone-demote; web-p7 review 6, N2)

Alice (Fin `write`) založí v Fin priečinok S2 a v ňom položku x2; admin ju
potom urobí čitateľkou Fin. Nič nie je podvrhnuté. Denník označí Fin za
neaktuálny (čaká na re-key zníženia, ktorý pošle najbližší push admina,
`finish_handover_rekeys`) a pravidlo stiahnutej kópie v jadre pýtalo len
dnešný prístup: Alice vo Fin zapisovať nesmie, takže S2 a x2 odmietlo každé
zariadenie, ktoré ich posúdilo znova:

- telefón posudzuje každú držanú kópiu pri každom načítaní: S2 a x2 zmizli
  z jej pohľadu pri najbližšom pulle a plný resync ich nevrátil (5 uzlov /
  2 položky → 4 / 1); desktop Alice x2 čítal ďalej;
- full resync desktopu admina x2 zahodil; jeho push potom urobil re-key bez
  S2 a x2, tie ostali na starom kľúči Fin a každé zariadenie, ktoré ich
  posúdilo potom (Carolin full resync), ich odmietlo natrvalo (x1);
- stránka prihlásená po znížení ich neukázala nikomu; Alice na novej
  stránke, telefóne či desktope neotvorila kľúč Fin vôbec, lebo jej obálka
  hovorí `write`, kým re-key nezapečatí novú na `read`.

Teraz jadro drží `former_writers` (DESIGN_TEAM_LOG §4.2): stiahnutá kópia
aktívneho člena, ktorému `access.set` vzal `write` počas aktuálneho kľúča
priečinka, zapečatená tým kľúčom, je zapísaná, kým mohol zapisovať; jeho
obálka na ten kľúč s úrovňou `write` platí. `folder.key` (re-key zníženia)
to končí. Nový zápis takého člena server aj klienti odmietnu (push).
Telefón, desktop aj stránka sa rozhodujú tým istým pravidlom jadra, oprava
je len v jadre (a v zrkadlách stavu: `teamlog.py`, `teamlog.js`,
`team_log.dart`). Test `tests/test_r13_demoted_writer_keeps_her_items.py`,
vektory `downgrade_*` a `a_reader_who_lost_access_never_wrote`, mutanty
PD1 až PD9.

Ostáva (cena, rovnaká ako pri `former_admins`): kópiu, ktorú taký člen
podpíše po znížení tým istým kľúčom, server nevezme, no klamúci server ju
môže podať a do re-keyu zníženia ju klienti vezmú; re-key ju prezapečatí
a podpíše adminom, takže ostane natrvalo. To isté okno berie aj stiahnuté
zmazania a presuny von z priečinka, ktoré člen podpíše po znížení, pri
hocičích položkách v ňom, a re-key ich nevráti. Podpísané údaje nenesú čas, takže ju od zápisu spred zníženia
nerozlíšia; člen mohol taký obsah zapísať aj tesne pred znížením. Okno
trvá do najbližšieho pushu admina. Člen odobratý z organizácie
(`member.remove`) túto výnimku nemá, kým nie je aktívny (ako `former_admins`;
znovu pridaný pred re-keyom ju má opäť); jeho prípad tento balík nemení.

Revízia 1 (review 1 B1, B2): to isté platí pre presun von a pre zmazanie.
Ops je druhý tímový priečinok (Alice zapisuje, Carol číta); Alice presunie
x2 z Fin/S2 do Ops, kým do Fin zapisuje, a admin ju potom urobí čitateľkou
Fin. Stiahnutý presun von sa posudzoval dnešným prístupom k priečinku, kde
zariadenie držalo kópiu (`move_refusal` pýtal `may_write`): telefón Alice
nechal x2 v S2 aj po plnom resyncu a po jej úprave v Ops a re-keyi zníženia
x2 z telefónu zmizlo natrvalo; Carolin delta pull presun aj každú ďalšiu
verziu preskočil a jej full resync (v okne aj po re-keyi) x2 zmazal (x1).
Teraz sa stiahnutý presun posudzuje ako stiahnutá kópia (`wrote_there`) a
opustenie kópie, ktorá už nie je časťou priečinka (pod jeho nahradenou
generáciou kľúča, alebo pod kľúčom, ktorý denník nepozná, od člena, ktorý
tam zapisovať nemôže), z neho nič neodoberá (DESIGN_TEAM_LOG §4.2). Push
ostáva na `may_write`; presun čitateľa von z kópie pod aktuálnym kľúčom
priečinka sa odmieta v okne aj po re-keyi. Zmazanie, ktoré Alice urobila
pred znížením, zariadenie stiahnuté až po ňom nasleduje (Carol ho predtým
odmietla a x2 nechala živú). Test
`tests/test_r13_demoted_writer_moved_item.py`, vektory `downgrade_*` a
`downgrade_then_rekey_a_move_out_of_the_old_key`, `core/tests/authority_write.rs`,
mutanty PD10 až PD22.

Cena navyše: zariadenie, ktoré drží kópiu pod nahradeným kľúčom priečinka,
vezme od klamúceho servera aj presun von, ktorý podpísal čitateľ (napr.
Carol do Ops, kde zapisuje). Treba na to dve veci: akýkoľvek `folder.key`
toho priečinka (re-key zníženia, ale aj odobratia člena či odovzdania) a
server, ktorý zariadeniu prezapečatenú kópiu z toho re-keyu zadrží.
Telefón kópiu pod starou generáciou pri každom načítaní sám odmietne, takže
mu nezmizne nič, čo ukazoval ako platné. Zariadenie, ktoré kópiu znovu
neposudzuje (desktop na delta pulle), ju do presunu ukazuje (Dave číta x2 = a1 vo
Fin/S2), presun vezme a jeho full resync položku nechá v cieľovom priečinku
pod jeho pravidlami. Kópiu pod aktuálnym kľúčom priečinka čitateľ von
nepresunie (v okne ani po re-keyi).

Revízia 2 (review 2 B1): revízia 1 posudzovala kópiu pod kľúčom, ktorý
denník nepozná, podľa jej podpisovateľa, no desktop si pri riadku
podpisovateľa nedrží. Každá taká kópia teda nebola časťou priečinka a
desktop Alice (zapisuje Fin, p1 vo Fin/S2 pod jej osobným kľúčom, platná
kópia) vzal od klamúceho servera Carolin presun p1 do Ops (94d4098 ho
odmietal). Teraz je kópia bez podpisovateľa podpísaná vlastníkom vlastného
kľúča účtu, ktorým je zapečatená (inú takú kópiu `item_refusal` neberie), a
ak ani ten nie je známy, je časťou priečinka. Presun von, ktorý Alice
urobila, kým zapisovala, desktop nasleduje aj po re-keyi. Test
`tests/test_r13_demoted_writer_held_signer.py`, `core/tests/authority_write.rs`,
mutanty PD23 až PD28.

Revízia 3 (review 3 B1, N1, N2): podmienku obálky, že úroveň `write` platí
len členovi, ktorému denník dáva `read`, netestovalo nič. Bez nej by bývalý
admin, ktorý kľúč Fin sám vytvoril, zapisoval tam a potom stratil rolu aj
prístup k Fin, otvoril na novom zariadení či stránke kľúč Fin obálkou na
`write` (`may_hold_key` je pravda, lebo kľúč vytvoril). Teraz to drží vektor
`former_admin_key_author_write_to_none_opens_nothing` (obálka na `write` aj
`read` neplatí), mutant PD29. Odvodený podpisovateľ držanej kópie bez
podpisovateľa sa berie len z vlastného kľúča účtu (bez rodiča): prípad v
`core/tests/authority_write.rs` a `tests/test_r13_demoted_writer_held_signer.py`,
mutant PD30. Kód sa nemení.

## Opravené: obnova celého servera a odobratie, ktoré stratila (R13 restore-fix; D4 (1), H1 a H3)

Poctivý server, bežná porucha. Našla ich skúška na skutočnej MariaDB.

**H1, priečinok čitateľný na jednom zariadení.** Notebook odoberie Carol
(priečinok F dostane kľúč K2), databáza sa obnoví zo zálohy spred toho, druhý
desktop spraví plný resync a zmení tím, potom plný resync notebooku. Ten
zaradil svoje stratené záznamy znova, aj `folder.key` s K2, ktorý server
nemá: F mal podľa denníka kľúč, ktorý nemal nikto iný, a nikto doň nezapísal.
Ak druhý desktop F medzitým prekľúčoval, denník `folder.key` odmietol a s ním
sa odložilo aj odobratie Carol. Teraz sa stratený re-key znova nemenuje:
odobratie (alebo zníženie práva) ide samo, F po ňom čaká na re-key a najbližší
push ho urobí z K1 (keď F na re-key nečaká, pozri „Kto dostal starý kľúč“). Platí pre desktop (`_drop_rekeys_the_server_lost`), web
(`webRekeysTheServerLost`) aj telefón (`TeamLogRemake.lostKeys`); web a telefón
sa servera pýtajú cez `/api/objects/held`. Prvý kľúč nového priečinka a kľúč,
ktorý server má (stratil sa len denník), sa menujú ako doteraz.
Po webe a telefóne urobí re-key ďalšia synchronizácia desktopu alebo stránky
admina (stránka od I12).
Menuje sa aj vtedy, keď desktop na stratenom kľúči drží samotný priečinok F
(ide na server aj s kľúčom), a s ním re-key pred ním. Položka, ktorú resync
len podržal pod strateným kľúčom, na to nestačí (review 1 B2: denník menoval
kľúč, ktorý na server nikdy neprišiel, alebo odložil obe odobratia): re-key,
ktorý príde, ju zapečatí znova.

**Člen, ktorý stratené re-key videl** (review 1 B1). Jeho zariadenie čaká, kým
autor stratenú zmenu urobí znova. Re-key, ktorý už nikto neurobí, by čakalo
navždy: jadro odpustí len ten, ktorý F posunul z toho istého kľúča, druhý
v poradí nie. Klient preto jadru menuje (`given_up`) stratený `folder.key`
priečinka, ktorý na strane servera po rozvetvení dostal kľúč, ak to urobil admin
podľa vlastnej kópie zariadenia (`team_log_fork._settled_there`, web
`webSettledThere`, telefón `_settledThere`). Čo stratený denník dával členovi,
ktorého tam odobrali, odpúšťa pravidlo o odobratom členovi vyššie
(`unnamed_removal.moot`). Na stratené odobratie sa čaká ďalej a admin, ktorého
menuje len strana servera, nevyrieši žiadny kľúč (R16-H1).

Dôvod re-key mohol na strane servera aj zaniknúť (review 2 B1): po zálohe
dostala Eve zápis a potom len čítanie, po obnove jej druhý desktop dal rovno
čítanie alebo ju odobral. F tam na nový kľúč nečaká, nikto ho neurobí a Davovo
zariadenie čakalo navždy, aj so súkromnými položkami. Stratený `folder.key` sa
preto odpustí aj vtedy, keď priečinok podľa denníka servera na re-key nečaká
(`may_seal` a žiadny bývalý admin s jeho kľúčom) a každý admin na hlave
servera je adminom aj v kópii zariadenia. Kým tam dôvod je a chýba len re-key,
zariadenie čaká: inak by sa vrátilo na kľúč, ktorý pozná odobratý člen alebo
bývalý admin.

**Kto dostal starý kľúč po zálohe** (review 3 B1). Eve dostala po zálohe zápis
do F, jej zariadenie si vzalo K1 a potom jej admin právo znížil alebo ju
odobral (re-key na K2). Po obnove ju odobral druhý desktop. Obnovený denník jej
právo na F nikdy nemenoval, F teda na nový kľúč nečakal a nové položky sa
pečatili kľúčom K1, ktorý Eve má. Desktop admina si preto pri nasledovaní
denníka zapíše, komu jeho stratené záznamy dali (alebo zmenili) prístup do
priečinka, ktorého re-key sa stratil
(`team_log_fork._note_who_held_the_replaced_keys`). Najbližší push priečinok
prekľúčuje, ak im ho denník už nedáva; platí to aj pre člena odobratého a znova
pridaného bez F. Kým sa tento desktop neozve, F ostáva na K1
(stránka admina to od restore-2 robí tiež, pozri nižšie).

**Odobratý a znova pridaný člen dostal F späť** (R13 int10-fix, D4 (2)). Oprava
vyššie sama tento prípad nepokryla, hoci to jej popis tvrdil. Eve dostala po
zálohe zápis do F a notebook ju odobral; po obnove ju druhý desktop odobral
tiež a pridal späť bez F. Notebook, web aj telefón potom pri nasledovaní
denníka urobili znova stratený `access.set`, ale nie odobratie po ňom, lebo to
isté už na serveri bolo: Eve mala znova zápis, F ostal na K1 a nikto sa to
nedozvedel. Odobratie, ktoré zariadenie stratilo a server ho má, teraz berie
všetko, čo členovi zariadenie dalo pred ním (právo, pridanie, rolu aj s druhou
polovicou odovzdania); čo mu dalo po ňom, urobí znova ako doteraz. Desktop
`team_log_fork._without_what_a_lost_removal_took`, web `TL.forkRemovals`,
telefón `teamLogForkRemovals`; spoločné prípady („kept“) v
`tests/vectors/team_log_fork.json`, mutanty IJ1 až IJ16. Ak F takto znova dal
členovi tím ešte pred opravou, treba mu ho odobrať: samo sa to neopraví.

**H3, re-key čakal na návrat každého člena.** Po strate databázy server
nepozná člena, ktorý ešte nespravil `sezam server rejoin`; jeho obálku nového
kľúča odmietol („unknown target user“) a s ňou celú dávku. Reseed s
čakajúcim odobratím, aj každý ďalší push, končil „Atomic re-key batch
conflict“, a keď sa člen nevrátil, natrvalo. Teraz ide dávka bez obálok účtu,
ktorý server nepozná (`rekey_absent_accounts.py`); obálka ostane vo fronte a
odíde po jeho rejoine. Predtým to vedel len re-key odovzdania v reseede.

**Grant čaká na člena, ktorého záloha nepozná** (R13 i18). Člen pribudol a
priečinok mu admin zdieľal až po zálohe. Po obnove pošle full resync adminovho
desktopu kľúč priečinka znova a obálka člena čaká, lebo server jeho účet nemá.
Čakanie je správne: všetko ostatné (aj nové položky v tom priečinku, odobratie
iného člena a rotácia identity) medzitým odíde a `sezam status` povie, na koho
sa čaká. Končí sa rejoinom člena (desktop, mobil) alebo jeho odobratím; člen
len so stránkou dostane priečinok po novom pozvaní. Hláška dovtedy tvrdila, že
server prišiel o databázu a bol naplnený znova, a poznala len príkaz desktopu.
Testy `tests/test_r13_i18_member_the_backup_does_not_know.py`, mutanty MB1 až
MB17. Ostáva: stránka takého člena hlási len „nesprávne heslo“ (server
neznáme meno zámerne neprezradí) a desktop člena, ktorý sa po schválení ani
raz nesynchronizoval, nemá denník, ktorý ho menuje: rejoin odmietne a s tým
istým trezorom sa znova nezaregistruje (denník kľúče odobratého účtu nevezme).
Aj jeho treba odobrať a pozvať s novým trezorom.

**Dva desktopy admina prišli k tým istým kľúčom inou cestou** (R13 i20, D4 (1);
poctivý server). Desktop dvakrát zmenil kľúče identity (K1, K2, K3) a server to
prijal. Server potom stratil denník. Notebook, ktorý o zmenách nevedel, prevzal
K3 heslom a vrátil denník tak, ako ho mal, s jediným záznamom, ktorý vie
podpísať: K1 na K3. Aj ten server prijal. Keď potom server prišiel o databázu a
naplnil ho desktop, alebo sa obnovil zo zálohy, bol na ňom znova denník
desktopu. Notebook ho odmietol natrvalo („names keys this device does not
hold“): K2 nikdy nemal, hoci o záznam ďalej ho vystriedal K3, ktorý má. To isté
stránka a mobil. Desktop, ktorý medzitým prešiel na denník notebooku, odmietol
vlastné dve zmeny ako stiahnuté. A člen, ktorý videl K2, čakal na zmenu, ktorú
už nikto neurobí.

Posledná zmena kľúčov nesie dôkaz podpísaný novým kľúčom nad odtlačkom všetkého
pred ňou. Kto má K3, teda každý krok k nemu urobil alebo prijal, a nikto iný tam
krok nevloží. Zariadenie preto jadro na kroky medzi tým nepýta, ak denník
servera končí na kľúčoch, ktoré účtu dáva aj jeho vlastná kópia, alebo cez ne
pokračuje ďalej, alebo (pri vlastnom účte) na tých, ktoré drží. Ak účet medzitým
prešiel ďalej, na K4, a server sa vrátil na K3, desktop, ktorý drží K4,
posledný krok podpíše znova z kľúčov servera (heslo a plná synchronizácia);
kroky pred ním k nemu len viedli. Stránka a mobil sa prihlásia znova a člen
počká, kým to desktop admina urobí (`team_log_fork.passed_rotations`, web
`TL.passedRotations`, mobil `teamLogPassedRotations`; spoločné prípady
`tests/vectors/team_log_passed_rotations.json`). Všetko ostatné platí ako predtým:
vlastné stratené zmeny sa urobia znova, na cudzie sa čaká, stiahnutá zmena roly
ostáva stiahnutá a denník, ktorý končí na K2 alebo na neznámom kľúči, sa
odmietne. Vlastnú stiahnutú zmenu kľúčov zariadenie prijme späť, len ak končí na
kľúčoch z jeho kópie, alebo ak na strane servera nie je od tohto účtu nič, čo by
samo nestiahlo: K2 mohol niekto ukradnúť. Testy
`tests/test_r13_fork_over_passed_rotations.py`,
`tests/test_r13_passed_rotations_rule.py`, mutanty TW1 až TW18, TWw1 až TWw14,
TWp1 až TWp14.

**Odobratie, ktoré čakalo vo fronte** (R13 i21). Admin odoberie člena na
desktope, ktorý odobratie nevie odoslať (výpadok siete, iné zariadenie medzitým
rotovalo identitu). `sezam revoke-user` aj `sezam status` povedia, že odobratie
čaká, a odíde s najbližším pushom. Ak medzitým server príde o databázu a tento
desktop ho naplní (`sezam server reseed`), odíde s denníkom: člen je v ňom
odobratý, jeho rejoin server odmietne a priečinky prezamkne najbližší push. Je
to správne; odobratému ostane, čo mal, a jeho desktop povie, že bol zrejme
odobratý a nech si vyvezie vlastné položky.

Opravená strata: kým odobratie čakalo, iné zariadenie urobilo člena na čas
adminom, člen prezamkol priečinky a rolu vrátil. Push čakajúceho odobratia
potom ukončil jedinú obálku nových kľúčov skôr, než ich niektoré zariadenie
admina prečítalo, a priečinky už admin neotvoril. Desktop teraz pred odobratím
bývalého admina stiahne kľúče, ktoré ešte neotvorí (`flush_team_log`); keď
server išiel späť, odobratie počká na full resync. Kto adminom nebol, toho
odobratie zastaví hneď, aj z desktopu, ktorý ešte nepozná nové heslo. Testy
`tests/test_r13_i21_queued_removal.py`, mutanty QR1 až QR18. Ostáva:

- Čakajúce odobratie sa nedá vziať späť. `sezam abandon-rekey --queued` zahodí
  len poradie re-keyov a tvrdí, že člen si kľúče ponechá, no odobratie ostane vo
  fronte (`sezam status` ho menuje ďalej), odíde s ďalším pushom a re-key s ním.
  Kto si to rozmyslel, pozve člena znova, s novým trezorom.
- Ak desktop odoslal odobratie a zanikol skôr, než priečinky prezamkol, a žiadne
  iné zariadenie admina kľúče člena z času, keď bol adminom, nestiahlo, priečinky
  neotvorí nikto z adminov (otvorí ich iný člen, ktorý ich má).

**Obálka kľúča, ktorý sa stratil a medzitým ho nahradil iný** (R13 i22, poctivý
server). Desktop B prekľúčoval priečinok (K1 na K2), server prišiel o databázu a
naplnil ho znova desktop A, ktorý K2 nikdy nemal. Plný resync vrátil na B denník
a dal K2 aj s obálkami čitateľov znova do fronty. Kým B stihol push, A sa
zosynchronizoval a z K1 urobil K3 (`lost_log_key.py`). Že K3 nahradil K2, nehovorí
žiadny archív, len denník, a na ten sa B nepýtal: obálky K2 mu ostali vo fronte,
server ich odmietal pri každom pushi („envelope references unknown DEK“) a
`sezam status` tvrdil, že ich `sezam push` pošle. Horšie boli dve veci, ktoré
používateľ medzitým urobil na B: rotácia identity takú obálku niesla a server ju
odmietol celú, takže z B už neodišlo nič, a grant čakajúci na svoj `access.set`
nikdy nedošiel. Uviaznutý push ukončil plný resync, ale nič ho nemenovalo. Teraz rozhoduje
overený denník (`sync_own_keys._folder_key_now`): obálka nahradeného kľúča odíde z
fronty, keď je nový kľúč na zariadení, a čakajúci grant prejde na nový kľúč.
Žiadny člen tým o nič nepríde: obálku nahradeného kľúča server neprijme, pod K2 na
serveri nič nie je (čo ním B zapečatil, odíde pod K3) a čitateľovi z denníka,
ktorý K3 nemá, ho zapečatí najbližší sync desktopu admina. Testy
`tests/test_r13_i22_envelope_of_a_replaced_key.py`, mutanty EK1 až EK13. Ostáva: čo
v tomto okne zmazal člen a A to nevidel, z koša zmizne (je v uloženej kópii,
ktorú urobí plný resync); a člen, ktorý priečinok dostal až po strate, môže mať
z času pred ňou rovnako starú kópiu položky pod K2, ktorú neotvorí: jeho `pull`
ju ohlási ako rozpor a `sezam pull --full-resync` ju nahradí.

**Úroveň grantu zmenená skôr, než grant odišiel** (R13 i23). Admin zdieľal
priečinok bez spojenia („it goes with the next push“) a tomu istému členovi
hneď dal inú úroveň. Druhý grant čakal ako dávka, ktorá sťahuje obálku prvého,
no jeho `access.set` ostal vo fronte a určil úroveň novej obálky: server dávku
odmietol a s ňou každý ďalší push zariadenia. Stačil jeden výpadok siete, bez
chyby servera. `sezam abandon-rekey` aj full resync po obnove grant zahodili.
Teraz nový grant nahradí čakajúci priamo vo fronte, prežije full resync a
odíde s ďalším pushom. Ak prvý grant predsa došiel a stratila sa len odpoveď,
zvýšenie prejde; zníženie server odmietne (chce nový kľúč), push to povie a
zopakovaný príkaz ho spraví. Podpriečinok s vlastným kľúčom, ktorý admin
nikomu nedal, ostáva členovi zatvorený aj po takej zmene: každý čakajúci grant
nesie do denníka aj kľúče podpriečinkov, nespolieha sa na ten, ktorý nahrádza.
Platí to aj pre podpriečinok, ktorý vznikol medzi oboma grantmi: ak ho má člen
čítať, treba ho zdieľať zvlášť. Testy
`tests/test_r13_i23_grant_changed_before_it_went_out.py`, mutanty GL1 až GL6.
Ostáva: zvýšenie (read na write), ktoré ešte neodišlo, nad obálkou, ktorú
server už má, je naďalej dávka. Kto ju zahodí cez `sezam abandon-rekey` (po
obnove servera to full resync žiada), príde o zvýšenie a nikto mu to nepovie:
členovi ostane čítanie, `sezam grant-access ... --write` treba zadať znova a
prvý pokus po obnove môže server odmietnuť. Zahodené bez obnovy a zadané znova
sa tvári hotové, no zariadenie člena, ktoré priečinok ešte nemalo, ho neotvorí,
kým admin člena nezníži na čítanie (nový kľúč) a potom prípadne znova nezvýši.

Testy `tests/test_r13_restore_requeued_rekey.py`,
`tests/test_r13_rekey_without_absent_members.py`, `tests/test_r16_fork_following.py`, mutanty RS1 až RS51 (bez RS25, RS30 a RS35).

Ostáva:
- Admin po obnove odovzdal rolu skôr, než člen synchronizoval: zariadenie
  člena, ktoré videlo stratený re-key bez dôvodu na strane servera, čaká, kým
  nespustí `sezam team-log follow-server ODTLAČOK`.
- Po obnove odovzdal druhý desktop rolu admina inému členovi: stratené
  odobratie sa na notebooku odloží (vidno ho v `sezam team-log queue`) a po
  vrátení roly sa už znova zaradiť nedá, lebo je v dávke so stratenou
  `folder.key`. Člena treba odobrať znova.
- Člen pridaný po zálohe: server jeho stratené pridanie odmietne (účet nemá) a
  odobratie z tej istej dávky sa odloží s ním. Vidno to a odobrať sa dá znova.
  Zariadenie iného člena, ktorý to pridanie videl, naň čaká natrvalo, lebo ho
  už nikto neurobí; cesta von je `sezam team-log follow-server ODTLAČOK` (web
  a telefón: „Nasledovať denník servera“) po overení odtlačku s adminom.
- Vlastný záznam, ktorý zariadenie stiahlo, lebo prešlo na iný denník, a ktorý
  obnova zo zálohy vráti (I20, nález navyše; platilo aj predtým, bez zmeny
  kľúčov): záloha drží grant z desktopu, server stratí denník, notebook vráti
  kratší a pridá doň člena, desktop prejde naň a grant urobí znova, potom sa
  server obnoví zo zálohy. Desktop jeho denník odmietne („one this device
  withdrew“). Server, ktorý si odmietnutý záznam nechal, a obnovený server tu
  zariadenie nerozozná. To isté platí, keď je záloha spomedzi dvoch zmien kľúčov
  a iné zariadenie účtu na obnovenom denníku tím už zmenilo.
- Stránka alebo mobil účtu, ktorého zmena kľúčov sa obnovou stratila celá
  (záloha končí na K1, notebook medzitým tím zmenil), sa prihlási na K1, no
  denník servera odmieta, lebo jej kópia končí na K3 (I20, nález navyše;
  platilo aj predtým). Skončí to, keď desktop s K3 zosynchronizuje: zmenu pošle
  znova. Ak ten desktop už nie je, treba nový prehliadač alebo novú inštaláciu.
- Právo, ktoré druhý desktop dal po obnove nižšie, než bolo stratené: notebook
  zopakuje aj stratené vyššie právo a člen skončí s ním (v príklade vyššie má
  Eve zápis). Po obnove treba práva členov skontrolovať.

## Opravené: po obnove servera sa dá do každého priečinka znova zapisovať (R13 restore-2; D4 (1), D5 zásada 3)

Poctivý server, bežná porucha. Štyri miesta, ktoré restore-fix nechal otvorené.

**Stratený kľúč, ktorý denník menuje.** Stránka admina odobrala Carol
(priečinok F: K1 na K2), žiadny desktop potom nesynchronizoval, databáza sa
obnovila zo zálohy spred toho a prvé zariadenie (stránka alebo zariadenie
člena) vrátilo koniec denníka. Ten menuje K2, ktorý server nemá: do F už nikto
nezapísal a zlyhalo aj každé ďalšie odobratie. Teraz zariadenie admina, ktoré
K2 nemá a otvorí najnovší kľúč, ktorý na serveri je, urobí ďalší kľúč K3 a jeho
`folder.key` menuje K2 ako nahradený. Robí to desktop (`lost_log_key.py`,
`finish_lost_key_rekeys`, pred každým iným re-key) aj web
(`rekeyWebOverLostKeys`); telefón re-key nerobí. Kto K2 drží a vráti sa neskôr,
prejde na K3; čo po zálohe napísal pod K2, je v kópii, ktorú uloží úplný resync.

**Položka pod strateným kľúčom, ktorú člen vrátil skôr** (int10-e2). Dave po
obnove spravil úplný resync a `sezam restore`: jeho položka je na serveri pod K2,
K2 nie, lebo člen kľúč priečinka neposiela. Desktopy admina na nej skončili
s „Cannot decrypt entry …; re-key rolled back“ pri každej synchronizácii
a neodišla ani práca v iných priečinkoch. Položka aj podpriečinok, ktoré menujú
kľúč, čo denník vedie pri tom istom priečinku a toto zariadenie ho nemá, teraz
re-key ani ďalšie odobratie nezastavia: ostanú na ňom a znova ich zapečatí
zariadenie, ktoré K2 drží, keď mu po K3 stačí obyčajná synchronizácia: desktop,
stránka alebo telefón toho, kto ich napísal, aj desktop a stránka admina. Desktop,
ktorý sa vráti až po K3 a musí najprv spraviť úplný resync, pri ňom K2 zahodí
a položku neukáže ani on. K2 je v kópii, ktorú pred tým uložil: `sezam restore
<súbor>`, ktorý úplný resync menuje, a synchronizácia položku vrátia na všetky
zariadenia. Test `tests/test_r13_restore_item_under_lost_key.py`, mutanty NX1
až NX4.

**Položky toho, kto už zapisovať nesmie** (odobratý, alebo znížený na čítanie).
Na serveri ostali pod K1 s jeho podpisom a denník ich už nikdy nepustí. Čo z
nich admin drží tak, ako to prijal, kým zapisovať smel, pošle znova nad
odmietnutú kópiu, vo všetkých priečinkoch a hocikedy príde: aj keď K3 urobilo
iné jeho zariadenie, ktoré ich nemalo. Na desktope pri úplnom resyncu
(`resync_went_back.keep_of_a_writer_out`), na webe pri každom stiahnutí
(`webHeldOfWritersOut`). Čo zmenil alebo zmazal medzi obnovou a návratom
denníka, sa neberie. Položku, na ktorej má desktop neodoslanú zmenu, nepošle:
aj so zmenou ostane v kópii, ktorú úplný resync uloží (pravidlo b), a vráti ju
iné zariadenie admina, ktoré ju má. Ak re-key robí web, súdi kópie
podľa denníka v stave, keď sa do priečinka pod K1 ešte dalo zapisovať
(`webLostKeyRekey`).

Čo zmazal, kým zapisovať smel, ostane zmazané: re-key zmazané položky znova
nepečatí, takže aj také zmazanie leží bez akejkoľvek obnovy pod nahradeným
kľúčom s jeho podpisom. Zariadenie admina ho prebije len vtedy, keď serveru
chýba niektorý kľúč priečinka od kľúča toho zmazania ďalej: vtedy mohlo
vzniknúť až po obnove.

**Prístup po zálohe, ktorý odobrala len stránka.** Aj stránka admina si pri
nasledovaní denníka zapíše, komu stratené záznamy účtu dali prístup do priečinka
so strateným re-key (`noteWebLostRekeys`, v uloženom zázname tímu), a priečinok
prekľúčuje, ak im ho denník už nedáva alebo na re-key čaká. Keď sa požiadavka,
ktorou stránka stratené odobratie robí znova, cestou stratí, prehliadač drží
odtlačok denníka spred prevzatia obnoveného servera (`pinBeforeTakeover`) a pri
ďalšom stiahnutí ju zopakuje. Predtým nasledoval denník servera ako nový a
odobratý člen bol ticho späť. Preto aj prehliadač člena, ktorý obnovený server
prevzal, kým bol denník odmietnutý, neukáže nič, kým sa nevráti zariadenie autora
stratenej zmeny alebo kým člen v Dôvere tímu nezvolí „Nasledovať denník servera“.

**Odobratie na webe, kým sa iný člen po reseede nevrátil.** Dávka ide bez
obálok účtu, ktorý server nepozná, ako na desktope. Nový kľúč mu po jeho
`sezam server rejoin` zapečatí desktop admina pri najbližšom synchronizovaní,
alebo stránka admina, keď je to jediné zariadenie, ktoré má.

**Kto do priečinka patrí a obálku na K3 nedostal** (int10-d; pridaný po zálohe,
takže server jeho účet nepoznal, keď K3 vznikol). Zariadenie admina mu K3
zapečatí, keď sa vráti. Archív K2 nepríde, kým sa neozve zariadenie s K2: kľúč, ktorý K3 preskočil (archív
K3 otvára K1), sa neberie ako skryté odobratie, inak by ho nedostal nikto a
navždy. Iný re-key bez archívu kľúč zadrží ďalej (`_removed_before`,
`webKeysPassedOver`).

**Posledná zmena odobratého člena v inom priečinku.** Keď iné zariadenie
presunulo priečinok, v ktorom zmenu poslal, a cesta domov ešte neprebehla
(`bring_home`), staršia kópia z iného zariadenia admina ju neprebije: stojí ako
zmazanie vyššie, ak sa celá otvorí a serveru nechýba kľúč priečinka od jej
kľúča ďalej. Keď stratený kľúč medzitým na server vrátilo zariadenie, ktoré ho
malo, platí to aj o tom, čo tam odobratý člen presunul po obnove.

**Prehliadač, ktorý prevzal obnovený server, kým sa na denník čakalo.** Kópie
odložené pri potvrdenej obnove už neplatia ako verzia, ktorú server dal: jeho
kópia tej istej verzie sa prevezme a „EQUIVOCATION“ sa nehlási. Dva obsahy tej
istej verzie po prevzatí sa hlásia ďalej.

**Telefón, ktorý spravil úplný resync skôr, než vznikol K3** (int10-e2). Kópie
servera (verzia 1 pod K1) denník odmieta, takže telefón si nechal svoje (verzia 2
pod K2). Kópie pod K3 majú tiež verziu 2: telefón ich bral ako druhý obsah verzie,
ktorú drží, ukázal prázdny priečinok a poctivý server vyhlásil za nedôveryhodný,
bez cesty von. Kópiu, ktorú si úplný resync nechal, teraz nahradí každá, ktorú
denník pustí (`keptThroughResync`). Platí to len o tej jednej kópii: dva obsahy
tej istej verzie sa po nej hlásia ďalej. Test
`tests/test_r13_restore_phone_next_key.py`, mutanty NX5 až NX9.

**Čo telefón napísal alebo vrátil zo súboru skôr, než vznikol K3** (b3). Išlo to
na server pod K2. Laptop, ktorý K2 nemal, to na ňom nechal, a po K3 to zmizlo
zo všetkých zariadení aj z telefónu, bez jediného slova. Telefón teraz ako
desktop a stránka znova zapečatí, čo jeho účet v tímovom priečinku podpísal
a server prijal, keď je to pod nahradeným kľúčom toho priečinka: o verziu
vyššie, aktuálnym kľúčom z denníka. Po K3 to ukáže hneď prvá synchronizácia
telefónu, na ostatné zariadenia to odošle jeho ďalšia. Nepečatí, čo podpísal niekto
iný, čo je zmazané, čo má server v inej kópii, ani kde účet už zapisovať nesmie:
také ostane, ako je, a odíde, keď právo na zápis dostane späť. Mení sa len kľúč:
keď tú istú položku medzitým poslalo iné zariadenie (znova zapečatenú, zmenenú
alebo zmazanú), platí to a telefón sa na nič nepýta. Testy
`tests/test_r13_phone_own_writes_rekey.py`, mutanty PW1 až PW28.

**Kľúč poslaný znova ide aj so svojím archívom** (I11, pravidlo x1). Laptop
prekľúčoval F z K1 na K2 a server sa obnovil zo zálohy spred toho. Plný resync
laptopu poslal K2 znova, no archív K2 zahodil, a z viacerých stratených kľúčov
poslal len posledný. Keď potom admin odobral niekoho iného skôr, než sa vrátil člen
pridaný po zálohe, chýbajúci archív vyzeral ako skryté odobratie a člen ostal bez
kľúča. Teraz plný resync desktopu admina pošle všetky vlastné kľúče priečinka, ktoré
server stratil, a archív každého vlastného kľúča, ktorý na serveri chýba; aj keď sa
predošlý push prerušil pred archívmi. Archív ďalej menuje, koho výmena odobrala:
ten kľúč nedostane, ani keď sa neskôr stratí aj denník. Nahradený kľúč ide bez
priečinka, rovnako ako pri reseede; nový desktop ho už neberie za kľúč auditu a
stránka číta aj značku pod ním. Testy `tests/test_r13_archives_sent_again.py`,
mutanty AR1 až AR10, ARw1 až ARw3. Rejoin člena archívy neposiela (server ich berie
len od admina), stránka neposiela znova žiadny kľúč; reseed ich posielal aj predtým.

**Aj archív výmeny kľúča, ktorú urobil bývalý admin** (I15, pravidlo x1; poctivý
server). Dave bol chvíľu admin, odobral Carol a prekľúčoval F z K1 na K2, potom
rolu vrátil. Archívy berie server len od admina, takže Dave ich poslať nemôže, a
desktopy admina posielali len archívy vlastných výmen. Po reseede alebo obnove zo
zálohy preto archív pod K2 na serveri nebol a každý plný resync ho zahodil aj na
ďalšom zariadení. Nikto potom nevedel, koho výmena odobrala: člen, ktorého denník
do F púšťa a obálku nemal, kľúč nedostal. A keď sa neskôr stratil aj denník, nový
desktop nevedel ani to, že Carol je odobratá, a ďalší kľúč jej zapečatil. Teraz
desktop admina, ktorý K2 otvorí a archív pod ním má, pošle K2 ako kľúč svojho účtu
(pod svojím KEK) aj s archívom: pri reseede (aj po výmene, ktorú odovzdanie roly
ešte dlhovalo), pri plnom resyncu a z uloženej kópie (`sezam restore`). Rovnako to
už robil s kľúčom, ktorým sú zapečatené jeho neodoslané zápisy. Stránka uzná archív
výmeny kľúča od jej autora alebo od vlastného účtu. Keď K2 pošlú dve zariadenia
naraz, druhé dostane konflikt, ktorý jeho najbližší sync vyrieši. Dave svoj K2
potom už neposiela: server ho drží pod účtom admina, a jeho odmietnutie („not
owner“) by inak nedovolilo dokončiť rejoin a vracalo by sa pri každom push. Preto
ani jeho plný resync nevráti na miesto adminovej kópie jeho vlastnú: rátala by sa
za odoslanú a jeho neskoršia zmena hesla či identity by na ňu čakala navždy. K2
mu otvorí `key_store`. Testy `tests/test_r13_archives_of_a_former_admin.py`,
mutanty FA1 až FA8, FAw1.

Testy `tests/test_r13_restore_lost_key.py`, `tests/test_r13_restore_page.py`,
`tests/test_r13_restore_meets_grant_key.py`,
`tests/test_r13_restore_meets_edit_vs_move.py`, mutanty RT1 až RT81, MD1 až MD9.

Ostáva:
- Desktop, ktorému vlastný re-key nedošiel skôr, než niekto vrátil denník s K2,
  čaká na zariadenie s K2. Keď ho nemá žiadne, hláška povie `sezam
  abandon-rekey` a potom `sezam push`; iné zariadenie admina ho uvoľní samo.
- Položka odobratého člena, ktorú nemá žiadne zariadenie admina (ostal len nový
  prehliadač alebo nový notebook), ostane odmietnutá: že ju napísal včas, tvrdí
  iba server. Žiadny klient ju adminovi nemenuje.
- Zariadenie admina, ktoré ju má v staršej verzii než záloha, pošle túto staršiu:
  či novšia vznikla pred odobratím alebo po obnove, sa z nej nedá zistiť. Kto
  mal novšiu, má ju v kópii spred resyncu.
- Rovnako so zmazaním: keď sa kľúč stratil, zariadenie admina, ktoré zmazanie
  spred zálohy ešte nevidelo, položku vráti. A keď stratený kľúč na server medzitým
  vrátilo zariadenie, ktoré ho malo, čo odobratý člen zmazal po obnove, ostane zmazané.
- Bez obnovy vráti takú zmazanú položku alebo podpriečinok obyčajná synchronizácia
  desktopu, ktorý bol pozadu, a podpriečinok aj úplný resync (aj s položkou v ňom).
  Bolo to tak aj predtým.
- Položku, ktorú si odobratý člen medzi obnovou a návratom denníka presunul do
  svojho osobného stromu, tam má: server mu to vtedy dovolil a presun
  vlastnej položky sa neodmieta.
- Keď sa desktopu dávka s K3 cestou stratí a skôr, než ju zopakuje, urobí K3 iné
  zariadenie admina, ostane mu pri položkách odobratého člena konflikt s rovnakým
  obsahom na oboch stranách; vyrieši ho ktorákoľvek voľba.
- Keď web pri takom re-key nechá položku, ktorá sa neotvorí, na starom kľúči,
  nemenuje ju (pri odobratí ju menuje).
- Položku, ktorá ostala pod strateným kľúčom, desktop admina neukáže ani
  nemenuje, kým sa nevráti zariadenie, ktoré ten kľúč drží (stránka ju ukáže ako
  zašifrovanú).
- Telefón admina, ktorý K2 drží, znova zapečatí len to, čo podpísal jeho účet.
  Položku iného člena nechá na jeho zariadenia a na desktop alebo stránku admina
  s K2.
- Kto do priečinka patrí a obálku na K3 nedostal, sám ju nedostane, keď archív
  niektorej výmeny kľúča nemá už žiadny desktop admina (napr. K2 vyrobil bývalý
  admin a nový admin mal vždy len web): na server nepríde a nikto nevie, či výmena
  nezakrýva jeho odobratie. Cesta von: prihlásiť účet admina na desktope, aj na
  novom, synchronizovať a spustiť príkaz, ktorý napíše do logu: `sezam grant-access
  USER_ID FOLDER_ID [--write]`.

## Opravené: odobratie člena vždy dobehne (R13 rekey-net; D5 bod 3, pravidlá M a P)

Re-key po odobratí je nový kľúč, jeho obálky a záznam v denníku. Položky idú
v tej istej dávke, no jediná položka vedela dávku zastaviť natrvalo a priečinok
ostal na kľúči, ktorý odobratý člen drží. Na 298a1b4 to spravili:

- poctivý server: Alice si presunula vlastnú položku z Fin do svojho
  priečinka; laptop, ktorý ju držal, končil na „Atomic re-key batch conflict“
  pri každom pushi;
- položka, ktorá menuje kľúč Fin a neotvorí sa (aj jej názov), je vnorená
  prihlboko na čítanie alebo má dve časti pod dvoma kľúčmi;
- položka na verzii 2147483647 (server odmietol každý push, 422) alebo po
  novom zapečatení nad 1 MiB;
- položka, ktorej dĺžka názvu na začiatku nesedí: pull desktopu na nej skončil
  chybou, takže sa nedala odobrať ani Alice, ktorá ju poslala.

Pravidlo (`src/sezam/vault/rekey_net.py`, na stránke `buildWebRekeyBatch` a
`finishWebRevocation`):

1. Čo sa nedá znova zapečatiť, ostane tak, ako je, na kľúči, ktorý menuje.
2. Ak server dávku odmietne aj po pulle a prestavaní a odmietol len položky,
   dávka odíde s kľúčmi, obálkami a záznamom bez nich a položky idú hneď po nej
   po jednej. Odmietnutý kľúč, obálka či záznam re-key zastaví ako predtým, takže
   klamúci server nezmôže viac než odmietnutím pushu.

Položka, ktorej kľúč toto zariadenie nemá a denník ho pri tomto priečinku
nevedie, re-key stále zastaví (int10-e2). Jedna prehratá súťaž sa stále
prestaví, nič sa nevynechá. Admin sa dozvie, ktorá
položka ostala, prečo a čo s ňou („Item … stays on its folder's old key …“ v
`sezam revoke-user`, `sezam push`, `sezam status`, v GUI; na stránke hlásenie
`admin.rekey_items_left`). Desktop ju skúsi znova zapečatiť pri každom pushi.
Položku, ktorú si autorka odniesla, desktop hlási ako odmietnutý zápis;
`sezam pull --full-resync` prevezme kópiu servera. Priečinok, ktorého názov sa
neotvorí, na starom kľúči neostane, nové zariadenie by ho odmietlo aj so všetkým
v ňom: z desktopu aj zo stránky ide s id namiesto názvu a premenuje sa kdekoľvek
(desktop od small-ends). Položku, ktorá ostala, stránka po každom pulle nezapečatí ani
neposiela dokola. Položku s nesprávnou dĺžkou alebo s najviac štyrmi bajtmi
údajov desktop prevezme tak, ako prišla; neotvorí sa, dá sa však zmazať.

Položky, ktoré na stránke idú až po kľúčoch, sú po odobratí samostatnou prácou
vo fronte (`sendItemsAfterTheirKeys`): posiela ich každý pull, nedrží ich
žiadne ďalšie odobratie a nikoho znova neodoberú. Položka frontu odíde, len keď
ju server prijal alebo keď stránka prevzala kópiu, ktorá je zmazaná alebo pod
platným kľúčom; nič iné, čo server odpovie, ju nezahodí. Ide nad kópiu, na
ktorej vznikla, a nad kópiu člena, ktorého denník vyradil alebo ktorý v tom
priečinku už nesmie zapisovať (jeho klient ju neprinesie). Priečinok ide nad
každú kópiu pod vymeneným kľúčom: keby ostal, nové zariadenia by stratili
všetko v ňom.

Kým odobratie nie je dokončené, čakajú tie isté položky v jeho journale. Ak sa
medzitým na inom zariadení zmení heslo, front sa odloží aj s nimi, stránka si
vypýta staré heslo a položky sa vrátia ako čakajúce, nie ako úpravy: čo medzitým
zapečatilo iné zariadenie, nie je konflikt. Z journalu sa vrátia len tie, ktorých
nový kľúč server má; ostatné zapečatí odobratie samo, keď sa zopakuje.

Pravidlo M (únik L3): položku, ktorej názov a polia pečatia dva rôzne kľúče,
stránka ani telefón neotvoria, neuložia ani znova nezapečatia. Desktopu
odobratie nezastaví, jej polia nezapečatí a pull ju neprevezme
(`one_key_payload`), takže ju ani nepomenuje.

Pravidlo P (únik L2): server stratil záznam o odobratí Carol, denník ju znova
púšťa dnu a ďalší re-key (odobratie niekoho iného) by jej zapečatil, čo sa
odvtedy napísalo. Vlastný archív strateného re-keyu menuje, koho odobral.
Kým je v denníku aktívna, nie je práve odoberaná a tento účet jej potom
nevydal novú obálku, re-key sa odmietne s menom: najprv ju odobrať znova.
Znova vpustená týmto adminom prejde.
I7: preto jej zariadenie admina ani stránka samy nezapečatia kľúč, ani keď Carol
zmení identitu alebo ju zmení admin (obálka by pre pravidlo P znamenala „znova
vpustená“ a ďalší re-key by jej dal nový kľúč). Desktop vypíše príkaz
`sezam grant-access`, ktorým jej admin kľúč dá, ak ju v tíme chce. Kto bol naozaj
znova vpustený, má obálku z toho prístupu, aj keď ju ďalšie stratené re-key
preniesli na novší kľúč, a kľúče dostane ďalej. Pre svoju novú identitu si Carol
zapečatí sama kľúč, ktorý mala pred odobratím (zmena vlastných kľúčov, krok
3.1): nedozvie sa tým nič nové a pre pravidlo P to nie je obálka od admina, takže
nový kľúč nedostane. Testy
`tests/test_r13_rotated_and_back.py`, mutanty I72 až I76. Ostáva: ak ju znova
vpustil iný admin a záznamy o tom server stratil tiež, čaká na ten príkaz.

Testy `tests/test_r13_rekey_net.py`, `tests/test_r13_rekey_net_page.py`,
`tests/test_r13_rekey_net_phone.py`, mutanty RN1 až RN108.

Ostáva (neblokuje podľa D4):
- Vynechaná položka je na starom kľúči, ktorý odobratý člen držal; čo v nej
  bolo, čítať mohol. Zariadenie, ktoré ju nikdy nemalo, ju do nového zapečatenia
  odmietne („sealed with an old key generation“), kto ju má, číta ju ďalej.
- Neodoslaná úprava admina na položke, ktorú medzitým zmenil niekto iný, je
  konflikt a ďalší re-key priečinka naň čaká ako doteraz (`sezam conflicts
  resolve`).
- Názov zdieľaného priečinka na poslednej verzii (2147483647) sa nedá zapečatiť
  znova: po odobratí nové zariadenia priečinok nevidia (rovnako pred balíkom).
  Zariadenie, ktoré ho má, presunie položky do nového priečinka. Ďalšia verzia.
- Ak položka na stránke prehrá aj tretiu súťaž (jej autorka ju uloží medzi
  poslednou prestavbou a prijatím kľúčov) a autorka je stále členkou, ostane na
  starom kľúči, kým sa autorka nesynchronizuje (jej úprava platí), a stránka ju
  pomenuje. Ak autorku práve odobrali alebo potom prišla o zápis, platí znenie,
  ktoré stránka držala: úprava z posledného okamihu sa stratí. Tak isto názov
  priečinka, ktorý niekto v tej chvíli zmenil.
- Desktop nevie, kto archív podpísal. Člen, ktorý drží stratený kľúč, s klamúcim
  serverom vie podstrčiť archív so značkou iného člena: desktop potom žiada
  jeho odobratie, sám nikoho neodoberie. Vpustiť ho znova stačí.
- Člen vpustený znova bez priečinka (bez obálky od tohto admina) sa počíta ako
  vrátený denníkom: treba ho odobrať a vpustiť znova.

## Opravené: telefón člena pracuje v priečinku, ktorý mu zdieľajú (R13 phone-check; log-repair review 1, pozn. 4)

Zdieľaný priečinok visí v strome admina a jeho názov je zapečatený kľúčom
rodiča, ktorý žiadny člen nemá. Telefón taký priečinok vynechal a cesta od
novej položky nahor skončila na koreni admina: „Parent folder is
unavailable“. Stretol to telefón každého člena v každom zdieľanom priečinku:
položky boli vidno bez priečinka, nič sa tam nedalo vytvoriť a člen neupravil
ani vlastnú položku. Desktop toho istého účtu to vedel.

- Priečinok, ktorého kľúč účet drží, sa ukáže pod rovnakým zástupným názvom
  ako na desktope (`(shared folder …)`), v lište priečinkov navrchu. Kým je
  tímový log odmietnutý, a pre kópiu, ktorú log odmietol, sa neukáže.
- Nad tímovým priečinkom telefón ďalej nehľadá: kľúč je aj tak len súčasná
  generácia z logu. Pod priečinkom, ktorý neprečíta, sa zápis odmietne ako
  predtým.
- Hĺbku počíta z uložených riadkov, aj cez priečinky, ktoré neprečíta.
- Kto sa zaregistroval na stránke, nemal žiadny vlastný koreň (stránka ho robí
  len v trezore bez akéhokoľvek priečinka a člen dostane aj priečinky
  organizácie) a jeho telefón sa k účtu nepripojil („The vault has no root
  folder“). Telefón mu teraz pri pripojení koreň založí, ako ho má člen
  registrovaný na telefóne či desktope; adminovi nikdy.
- Server obnovený zo zálohy spred tohto koreňa: plný resync nechal telefón bez
  koreňa, nič sa nedalo zapísať ani vrátiť zo súboru. Telefón teraz pošle ten
  istý koreň znova (desktop si ho necháva tiež).
- Desktop: kto sa zaregistroval s už naplneným trezorom a notebook zavrel pred
  schválením, a potom sa ako prvé pripojilo iné jeho zariadenie, mal dva
  korene a obsah notebooku server odmietal pri každom pushi. Koreň notebooku
  sa teraz zmení na osobný priečinok „Personal“ aj vtedy, keď koreň účtu už na
  serveri je; doteraz len keď tam nebol.
- Jeden koreň na účet (review 1, B1). Kým zariadenie svoj koreň neposlalo,
  mohlo ho medzitým poslať iné zariadenie toho istého účtu; druhý koreň potom
  zostal navždy a ani jedno neukázalo priečinky toho druhého. Preto telefón aj
  desktop predtým, než svoj koreň pošlú, zistia, či server už iný koreň účtu
  nemá. Ak má, ich vlastný ustúpi: prázdny zmizne, neprázdny sa zmení na
  osobný priečinok „Personal“ so všetkým, čo v ňom je. Platí to po pripojení
  (telefón bez siete), po registrácii na telefóne aj po koreni, ktorý plný
  resync vrátil po obnove servera. Rovnako plný resync desktopu: ak obnovený
  server jeho prázdny koreň nemá a iné zariadenie medzitým spravilo nový,
  starý sa už znova neposiela. Koreň, ktorý sa na inom zariadení medzitým zmenil na
  „Personal“, plný resync desktopu tiež nenechá ako koreň (obsah koreňa účtu by
  neukázal).
- Telefón, ktorý systém ukončil uprostred plného resyncu, zostal bez koreňa a
  nič nezapísal; koreň si teraz spraví pri najbližšej synchronizácii.

Testy: `tests/test_r13_phone_member_shared_folder.py` (skutočný server,
účet registrovaný na desktope, stránke aj telefóne),
`mobile/test/inv7_phone_way_out_test.dart`, mutanty PC1 až PC36.

Ostáva:
- Stránka: člen registrovaný na stránke nemá koreň, kým sa nepripojí jeho
  telefón alebo desktop; dovtedy na stránke navrchu nič nevytvorí.
- Položku zdieľanú na úpravu (`shared`) v podpriečinku zdieľaného priečinka
  stránka a telefón ukazujú len na čítanie (úroveň berú z priameho rodiča);
  desktop ju upraví.
- Ak dve zariadenia účtu bez koreňa posielajú svoj koreň v tej istej chvíli
  (medzi otázkou jedného a jeho odoslaním stihne poslať druhé), účet má dva
  korene. Nič sa nestratí, no každé zariadenie ukazuje priečinky len jedného.

## Opravené: menšie veci pred vydaním (R13 small-ends)

- **Okno položky na webe a zdieľaný priečinok.** Názov zdieľaného priečinka
  pečatí kľúč priečinka nad ním, takže ho člen nepozná. Okno položky preto
  zdieľaný priečinok aj všetko pod ním vynechalo: z obrazoviek stránky sa v ňom
  nedalo nič vytvoriť a uloženie vlastnej položky, ktorá v ňom bola, ju z neho
  vyňalo. Okno teraz ponúkne každý priečinok, do ktorého účet podľa denníka
  smie písať (`webFolderTakesItems`), a vždy aj ten, v ktorom položka je; dá sa
  naň kliknúť aj v strome. V strome aj v okne sa volá „(zdieľaný priečinok
  XXXXXXXX)“, posledných osem znakov id, ako na desktope; cudzí nezdieľaný ostáva
  „(osobné — iného používateľa)“. Čitateľovi okno zdieľaný priečinok neponúkne.
  Priečinok vyberá používateľ: nová položka má predvolený ten, na ktorý klikol
  v strome, inak vlastný koreň; upravovaná len ten, v ktorom je. Keď jej
  priečinok už nie je (iné zariadenie ho zmazalo skôr, než ju videlo, alebo ho
  server zamlčal), ostane výber prázdny a uloženie si priečinok vypýta: predtým
  šla do priečinka, na ktorý sa kliklo naposledy, a jeho členovia ju prečítali.
  Test `tests/test_r13_page_window_shared_folder.py`, mutanty SE1 až SE9, SE41
  až SE44 a SE47.
- **Desktop člena hlásil konflikt „admin only“ pri každom pushi.** Desktop píše
  auditný záznam ku každej položke, ktorú vytvorí (aj k tomu, čo mal pred
  pripojením k účtu), a server ich berie len od admina. Každý sa preto vrátil ako
  konflikt, ktorý nemal ako skončiť; netýkalo sa to len notebooku naplneného pred
  pripojením, ale desktopu každého člena. Push ich teraz nehlási
  (`outbox.audit_for_an_admin`). Vlastné záznamy čakajú vo fronte a odídu, keď
  denník urobí z účtu admina (jeho ďalšie záznamy ich menujú ako rodičov).
  Adminovi, ktorý čaká na tímový denník, sa odmietnutie hlási ďalej (R18-M3).
  Test `tests/test_r13_member_push_reports_no_audit.py`, mutanty SE20 až SE25.
- **Odobratie z desktopu a priečinok, ktorého názov sa neotvorí.** Ostal na
  starom kľúči a nové zariadenie ho odmietlo aj so všetkým v ňom, kým ho ten
  jeden desktop nepremenoval (N1 druhej kontroly rekey-net). Push hneď po
  odobratí ho teraz zapečatí pod novým kľúčom s id namiesto názvu, ako stránka
  (`rekey_net.named_by_id`), a menuje ho, kým ho niekto nepremenuje (na
  ktoromkoľvek zariadení) alebo kým ho nezapečatí ďalšie odobratie; vtedy ho už
  vidno pod jeho id. Test `tests/test_r13_desktop_folder_named_by_id.py`, mutanty
  SE10 až SE14.
- **Telefón: odmietnuté prihlásenie nenechá prihlásené spojenie.** Keď server
  pri prihlásení menoval iný účet, telefón ho odmietol a trezor ostal zatvorený,
  ale token si nechal; synchronizácia potom bežala bez účtu a skončila chybou
  programu. Token teraz zahodí. Test
  `tests/test_r13_phone_refused_identity_keeps_no_session.py`, mutant SE40.
- **Telefón: neodoslaná zmena položky, ktorú iné zariadenie zmazalo a server jej
  náhrobok už odpratal.** Stačil poctivý server a telefón, ktorý bol mimo siete
  dlhšie, než server náhrobky drží. Žiadny pull potom nepriniesol kópiu, z ktorej
  by sa dalo vybrať: telefón hlásil „conflict“ pri každej synchronizácii, žiadny
  konflikt neukázal a „Použiť verzie servera“ nemalo čo použiť. Zmena teraz ide na
  odprataný (verzia, hash), ako na desktope (`keepOverCollected`): úprava položku
  vráti a používateľ ju môže zmazať. Konflikt, ktorý telefón ukazuje (náhrobok
  prišiel skôr, než ho server odpratal), ostáva na používateľovi. Verzia a hash
  sú z nepodpísanej odpovede: základ, ktorý by server nikdy nevzal, sa neberie,
  a odmietnutá zmena sa v tom istom pushi posiela znova len raz. Zmenu, ktorá sa
  znova zapečatiť nedá, telefón pomenuje a pokračuje ďalšími aj pullom.
  Vlastnú neodoslanú zmenu telefón ukazuje, aj keď autora položky medzitým
  odobrali: predtým ju skryl a nedala sa odoslať ani zahodiť.
  Test `tests/test_r13_phone_edit_of_a_collected_item.py`, mutanty SE30 až SE38,
  SE45 a SE46.
  Ostáva, na telefóne aj na desktope: ak bol zmazaný a odprataný aj priečinok,
  server zmenu odmieta s dôvodom. Adminovi („parent folder is deleted or
  missing“) stačí položku zmazať, na desktope aj presunúť. Členovi, ktorému bol
  priečinok zdieľaný („write_acl denied“), odmietne aj zmazanie: na telefóne to
  ukončí len úplná synchronizácia, ostatné sa synchronizuje. Priečinok, ktorý
  zoznam od nuly vynechal, zariadenie samo nezmaže ani nevráti (R12-N1).

## Opravené: neodoslané zmazanie na telefóne po odobratí člena (R13, I8)

Na telefóne sa položka upraví a potom zmaže, oboje neodoslané, a iné
zariadenie medzitým odoberie Carol (priečinok dostane nový kľúč). Zmazanie
nesie obsah položky do koša, aj neodoslanú úpravu. Telefón po re-keyi znova
pečatil len neodoslané úpravy, zmazania nie: keď používateľ v konflikte nechal
svoju zmenu, zmazanie odišlo pod kľúčom, ktorý Carol má, a úpravu si prečítala.
Položka či priečinok vytvorený a zmazaný bez siete odišiel tak aj bez konfliktu.

Telefón má teraz to isté pravidlo ako desktop (`_resealUnsent`, `_newestHeld`):

- Neodoslané zmazanie ide pod súčasným kľúčom svojho tímového priečinka, aj keď
  ho iné zariadenie presunulo inam alebo priečinok zmazalo. Zapečatí sa hneď po
  pulle, teda skôr, než sa dá v konflikte vybrať.
- Keď súčasný kľúč telefón nedrží: vo vlastnom priečinku zmazanie ostáva pod
  svojím kľúčom a odíde ako doteraz, na nič nečaká (R18-H3); presunuté ide pod
  najnovším kľúčom priečinka, ktorý účet sám vyrobil a drží.
- Člen drží kľúč priečinka len z obálky od admina a pull s re-keyom mu ju
  vezme. Telefón si kľúč neodoslanej zmeny nechával; teraz aj kľúč zmazania.
- Obsah sa pri tom nemení, ani výplň: zmazanie, ktoré server bral, neprerastie
  jeho limit.

Testy: `tests/test_r13_phone_unsent_delete_rekey.py` (skutočný telefón a
server), `mobile/test/r13_phone_unsent_delete_rekey_test.dart`, mutanty UD1 až
UD11.

Ostáva:
- Synchronizácia telefónu najprv odosiela a až potom sťahuje. Kým o odobratí
  nevie, pošle zmazanie (ako každú neodoslanú zmenu) pod starým kľúčom.
  Zmazanie položky, ktorú re-key znova zapečatil, server vráti ako konflikt a
  neuloží; zmazanie položky, ktorá na serveri nikdy nebola, prijme a pod starým
  kľúčom ostane. Rovnako `sezam push` bez pullu na desktope.
- Zmazanie, ktoré na telefóne člena čakalo už pred touto verziou, keď prišiel aj
  re-key, ostáva pod starým kľúčom: telefón ho už neotvorí.

## Opravené: re-key, ktorý po sebe nechal mŕtvy desktop, dokončí stránka (R13, I12)

Desktop admina odoberie Carol alebo ju zníži na čítanie. Záznam je v denníku,
re-key priečinka ide ďalšou požiadavkou a desktop skôr, než dorazí, navždy
skončí. Priečinok potom nevezme zápis od nikoho („folder waits for a re-key“).
Navždy to nebolo ani predtým: skončil to nový desktop admina prihlásený heslom
(pri prvom `sezam push`) alebo odobratie niekoho ďalšieho na stránke a nič
napísané sa nestratilo. Nikde to však nestálo a stránka po obnovení, „Znova
odoslať“, nový prehliadač ani telefón to neskončili. Adminovi, ktorý má len
stránku, správa radila počkať na admina.

Stránka admina teraz taký re-key urobí sama pri najbližšej synchronizácii, ako
push desktopu (`rekeyWebOverLostKeys`): kľúč ide presne tým, komu priečinok
dáva denník, odobratému nie, zníženému na čítanie, a archív menuje odobratého
(pravidlo P). Čo medzitým čakalo na stránke alebo u členov, príde. Kým na
stránke čaká iné odobratie, nerobí to: jeho vlastný re-key vezme aj tento
priečinok a kľúč by inak dostal aj člen, ktorý má odísť.

Aj tento re-key môže server stratiť s denníkom. Keď potom zariadenie, ktoré ho
nevidelo, urobí ďalší, čo stránka napísala pod strateným kľúčom, server
odmietal navždy („sealed with a key the team log does not know“). Stránka to
teraz zapečatí súčasným kľúčom priečinka (`webLostKeysReplaced`), ako novú
úpravu. Nerobí to, kým je v denníku súčasný kľúč, ktorý stratený nahradil (môže
ho mať odobratý), ani kým denník znova púšťa toho, koho stratený re-key
odobral.

Testy `tests/test_r13_i12_rekey_a_dead_desktop_left.py`, mutanty TK1 až TK11.

Ostáva:
- Telefón re-key nerobí. Ak má admin len telefón, treba otvoriť stránku alebo
  prihlásiť desktop; telefón to nepovie.
- Keď sa desktop predsa vráti a má neodoslanú úpravu položky, ktorú stránka
  medzitým zapečatila znova, je to konflikt ako po re-keyi iného zariadenia.
- Keď server pri takom re-keyi nevezme niektorú položku (živá položka pod
  zmazaným podpriečinkom), stránka ho skúša pri každej synchronizácii znova a
  priečinok čaká. Skončí to desktop alebo odobratie iného člena na stránke, ktoré
  pošle kľúče bez takých položiek.
- Čo napísala odobratá Carol a nemá to žiadne zariadenie admina, ktoré to
  prevzalo pred odobratím, admin neuvidí (ako pri obnove servera, vyššie). Keď
  také zariadenie príde neskôr, položku vráti.

## Triedenie nálezov pre vydanie (D4, R13)

Prevádzkovateľ nechal rozhodnutie na nás; platí pre nálezy hĺbkových
behov a recenzií pred vydaním.

Blokuje vydanie:
1. Poctivý server a akékoľvek zlyhanie (stratená odpoveď, pád, sieť,
   iné poradie, server obnovený zo staršej zálohy): žiadne vymknutie,
   žiadna strata dát, používateľ skončí synchronizovaný.
2. Zlomyseľný server: neunikne kľúč ani obsah a klient neprijme
   podvrhnutý zápis, pridelenie ani odobratie ako autorizované.
3. Vymknutie zlomyseľným serverom, len ak je trvalé: keď server prestane
   klamať (jeho uložené podvrhy môžu ostať), používateľ nemá cestu, ktorou
   skončí synchronizovaný so všetkými autorizovanými dátami.

Neblokuje (zoznam pre ďalšiu verziu): zaseknutie, ktoré trvá len kým
server klame (to je odopretie služby, ktoré server vie vždy).

Ďalšia verzia (podľa D4 neblokujú, opísané vyššie):
- R6Q „od nuly“: zariadenie bez kópie spred podvrhnutého presunu ukáže
  priečinok tam, kam ho podvrh dal, a pri re-keyi alebo úprave ho tam aj
  podpíše (potrebuje podpísanú históriu objektov v jadre a na serveri).
  Obsah pod kľúčom iného priečinka sa tým nikomu ďalšiemu neotvorí a cesta
  späť je (ďalšia časť).
- Plný resync pod podvrhnutým priečinkom zahodí overenú kópiu spred
  podvrhu; cesta späť je `sezam restore` uloženého súboru.
- Desktop člena pod priečinkom podpísaným znova na mieste ukazuje staršiu
  kópiu položky, kým podvrh stojí.
- Okno former_writers / former_admins do najbližšieho re-keyu: klamúci
  server môže podať kópiu, ktorú člen podpíše po znížení tým istým kľúčom;
  re-key v tom istom pushi ako zníženie by okno v bežnom prípade zavrel.

## Podvrhnutý presun podpísaný novým zariadením admina (R13, r2-launder)

Triedenie „od nuly“ stálo na tom, že starý obsah neunikne a poctivé
zariadenia presun odmietnu. Overenie na skutočnom serveri to vyvrátilo.
Carol (píše v Ops) so serverom podvrhne presun Fin/Sub do Ops. Nové
zariadenie admina (web aj desktop) ho vezme a pri odobratí Carol alebo
premenovaní Sub ho podpíše admin. Na `bfc33ec` potom:

- notebook admina, ktorý položku x v Sub zapísal, podpísaný presun
  nasledoval a zapečatil x kľúčom Ops: Bob (Ops číta, vo Fin nebol) ju
  prečítal. Carol na to prístup k Fin nepotrebuje. To isté urobila úprava x
  na otvorenej stránke.
- x zapečatená kľúčom Fin ostala po odobratí pod vymeneným kľúčom a nové
  zariadenie ju už nikdy neukázalo.
- kópia x s názvom pod kľúčom Ops a pôvodnými poľami pod kľúčom Fin (AAD
  sedí, verzia je tá istá) sa na webe otvorila a úprava či re-key dali heslo
  Bobovi; desktop odobratie nedokončil („Cannot decrypt entry“).
- vlastný priečinok admina, podvrhnutý do Ops, zapečatil kľúčom Ops aj
  notebook, ktorý ho mal celý čas (`fold_unlogged_folder_keys`). Nové
  zariadenie tak pri prvom pulle zapečatilo aj to, čo v ňom admin zmazal.
- keď admin potom na notebooku obnovil položku alebo priečinok z koša, alebo
  svojej položke znížil úroveň z 2 na 1, zapečatil ju kľúčom Ops: Bob ju
  prečítal.

Pravidlo: o čitateľoch kópie rozhoduje jej kľúč, nie strom nad ňou. Žiadny
automatický krok nezapečatí kópiu kľúčom, ktorý smie držať niekto, kto
nesmie držať jej vlastný (`vault/misplaced.py` `widens`, web
`webKeyWidens`, telefón `keyWidens`):

- stiahnutý presun: vlastná položka ide späť do priečinka svojho kľúča;
  vlastný priečinok, ktorý presunul iný účet, ide späť celý;
- re-key priečinka obsahuje len to, čo je v jeho vlastnom strome (rozhodnutie
  D5: žiadna jedna položka nesmie zastaviť odobratie člena). Čo ostalo pod
  vymeneným kľúčom v strome iného tímového priečinka, sa vráti až po ňom,
  po jednej položke v samostatnej požiadavke, priečinok pred tým, čo je v ňom:
  na desktope na konci každého pushu (`vault/bring_home.py`), na webe pri
  načítaní stromu (`bringWebStraysHome`). Vráti sa len kópia, ktorá sa celá
  otvorí a ktorú podpísal ten, kto vo Fin smel písať; posudzuje sa, kým je
  kľúč ešte platný, a zariadenie si ju zapamätá (`OTHER_KEY_WRITES_META`,
  na webe zapečatený záznam v prehliadači). Starú kópiu, ktorú server ukáže
  až po re-keyi, preto nikto nevráti. Keď proces skončí medzi re-keyom a
  návratom, dokončí to ďalšia synchronizácia toho istého zariadenia. Čo
  server odmietne (veľkosť, hĺbka, priečinok sám v sebe, cudzí strom) alebo
  čo zariadenie nevie posúdiť, ostane na mieste, zapíše sa do denníka
  programu a skúsi sa znova po ostatných; nevznikne z toho čakajúci zápis ani
  konflikt. Jedna synchronizácia vráti najviac 100 kópií a skončí po
  10 odmietnutiach; zvyšok ide s ďalšou. Z vlastného stromu účtu sa neberie nič ani
  položka, ktorú admin medzitým sám upravil;
- nad odoslanú úpravu člena sa nepečatí staršia kópia. Keď zariadenie položku
  drží a pull odmietol jej novšiu kópiu od toho, kto v priečinku jej kľúča
  smie písať, ide ďalej obsah tej novšej: pri re-keyi, pri návrate aj pri
  prepečatení, nech položku drží kdekoľvek a nech kópia prišla pred re-keyom
  alebo po ňom. Platí to pre kópiu, ktorú má server mimo priečinka jej kľúča;
  v ňom čaká na svoj priečinok alebo je z nej konflikt ako doteraz (`edits_what_is_held`, `take_newer_contents`, web
  `bringWebStraysHome`). Kópiu položky, ktorú zariadenie nedrží, takto neberie:
  nevie, či nie je stará. Platí to aj nad zmenou, ktorú zariadenie ešte
  neodoslalo (edit-vs-move, `_under_the_queued_change`). Ak zmena len znova
  zapečatila ten istý obsah (priečinok presunulo toto zariadenie alebo pull)
  alebo len maže, nesie obsah novšej kópie, zmazaná do koša. Ak má používateľ
  vlastnú úpravu, ide jeho a členova je v histórii položky (`sezam history`);
  za úpravu sa počíta aj neodoslaný presun samotnej položky, nie priečinka nad ňou.
  Rovnako, keď kópia, na ktorej zmena vznikla, nebola z priečinka členovej
  úpravy (zariadenie položku tam presunulo a odpoveď servera sa stratila):
  čia je, sa z nej nedá zistiť, preto nič nenahradí a je v histórii.
  Konflikt na vyriešenie z toho nie je: zastavil by každý re-key priečinka a
  člen so serverom by ho vedel vyrobiť kedykoľvek (D5 bod 3). Pravidlo beží na
  konci pullu a potom vždy, keď ide zmena nad kópiu, ktorú pull odmietol, nech
  je tá kópia kdekoľvek: v prebazovanom re-keyi, v pushi a pri priečinku, ktorý
  sa posiela znova pre položku v ňom (`_rebase_pending_rekey`,
  `refused_server_copy`, `supersede_refused_folder_above`). Na webe vlastná
  neodoslaná úprava čaká ako konflikt, na telefóne tiež; telefón priečinky
  nepresúva a re-key nerobí. Web pri odobratí samotného autora úpravy
  zapečatí v tej istej dávke obsah jeho kópie, nie starší, ktorý drží on, ak sa
  jeho kópia dá znova zapečatiť; položka ostane v priečinku, kde ju web má. Neberie
  ani takú kópiu, ktorá by po novom zapečatení presiahla limit servera 1 MiB
  (dá sa poslať aj bez výplne): v priečinku svojho kľúča by po každom re-keyi
  ostala na kľúči, ktorý odobratý člen drží;
- položka s dvoma kľúčmi nemá pre denník žiadny známy kľúč: žiadny klient
  ju neberie a odobratie nezastaví;
- úprava takej položky na webe a telefóne sa odmietne a povie prečo; na
  webe ju používateľ presunie do priečinka sám. Na desktope ostane každá
  zmena na mieste (úprava, nový názov priečinka, nižšia úroveň, obnova
  položky aj priečinka z koša) pod pôvodným kľúčom a čaká, kým ju používateľ
  nepresunie; push takú položku menuje a povie to. Platí to aj pre kľúč, ktorý
  má len tento účet. Kde by nových čitateľov nedala (vlastný priečinok účtu),
  zapečatí ju desktop kľúčom priečinka, v ktorom je. Odobratie člena taká
  položka ani priečinok nezastaví;
- priečinok s vlastným kľúčom, ktorý denník nepozná, preberá pod tímovým
  priečinkom jeho kľúč aj naďalej, no kôš, ktorý server už drží, ostane pod
  pôvodným;
- presun, ktorý urobí používateľ na desktope, vezme aj položky a názvy pod
  kľúčom iného tímového priečinka a zapečatí ich kľúčom cieľa, no len tam,
  kde presun zmenil tímový priečinok, v ktorom sú. Presun vnútri jedného
  tímového priečinka, presun samotného tímového priečinka ani priečinka nad
  ním nových čitateľov nedá: položky, ktoré v ňom čakajú, nechá. Rovnako
  stiahnutý presun: rozhoduje tímový priečinok, v ktorom položka naozaj je,
  nie cieľ presunu. Kto
  má položku čítať v priečinku, kde už je, dostane ju presunom doň.

Čo ostáva:
- Ak Carol podá x zapečatenú kľúčom Ops, nové zariadenie to od jej vlastnej
  položky nerozozná a podpíše ju. Pôvodný obsah takto podá, len ak Fin číta
  (vedela ho prezradiť aj ručne); vlastný obsah pod číslom x môže podať aj
  bez prístupu k Fin. Alice (Fin píše) x stratí. Cesta späť: admin na desktope presunie Sub
  späť do Fin a Alice x znova číta, Bob nie. Admin len s webom presunie
  položky po jednej (priečinok medzi kľúčmi web nepresúva). Ak Carol zmenila
  obsah, pôvodný je na desktope, ktorý x držal, v histórii položky (`sezam
  history`); inak len v zálohe.
- Položka iného člena v podvrhnutom priečinku ostane na serveri pod kľúčom
  Fin a nové zariadenie ju neukáže, kým admin nevráti priečinok alebo
  neurobí re-key Fin zo zariadenia, ktoré ju má alebo ju pull odložil.
- Keď Alice premenuje podpriečinok a admin ho tiež premenuje a neodošle,
  kým jeho druhé zariadenie presúva priečinok nad ním, platí adminov názov.
  Priečinok históriu nemá; že sa to stalo, je v denníku programu. Rovnako
  zanikne Alicin nový názov podpriečinka, ktorý tam presunul admin a odpoveď
  servera sa mu stratila.
- Zmazanie, ktoré Alice odoslala, kým zariadenie admina presúvalo jej
  priečinok, sa po ďalšom pushi toho zariadenia zruší: položka je späť s
  obsahom, ktorý malo ono. Nič sa nestratí, zmazať ju treba znova.
- Alice píše vo Fin aj v Ops, vezme y z Fin do priečinka v Ops a upraví ju, druhé
  zariadenie admina ten priečinok presunie do tretieho tímového priečinka a
  stránka, ktorá y stále drží vo Fin, Alice odoberie: stránka pošle nad jej
  úpravu starší obsah a v histórii nie je. Do Fin jej úprava nesmie (písala ju
  pre čitateľov Ops) a stránka históriu nemá. Desktop ju v histórii má.
- Telefón (staršie, aj bez presunu priečinka): položka upravená a potom zmazaná,
  oboje neodoslané, kým iné zariadenie odobralo Carol a re-keylo Fin. Keď
  používateľ v konflikte nechá svoju zmenu, telefón pošle zmazanie pod kľúčom,
  ktorý Carol má, aj s tou úpravou. Desktop ho zapečatí novým kľúčom
  (`newest_held`).
- Poslednú úpravu, ktorú Alice odošle medzi pullom a zápisom svojho vlastného
  odobratia (menej než sekunda), prepíše re-key staršou kópiou a v histórii nie
  je (staršie, aj bez presunu priečinka).
- Obnova servera zo zálohy spred presunu: notebook po úplnej resynchronizácii
  pošle presun Hers znova a y s poslednou Alicinou úpravou neukáže, kým sa Fin
  nere-keyuje. Na serveri a u Alice y je. Úpravu, ktorá v zálohe nie je, drží
  len súbor, do ktorého sa trezor pred resynchronizáciou uloží.
- Odobratý člen: poslednú úpravu odoslal pred odobratím, jeho priečinok medzitým
  skončil v Ops a zariadenie, ktoré ho odobralo, skončilo hneď po re-keyi. Ak sa
  potom prvé prihlási iné zariadenie admina so staršou kópiou, vráti sa tá:
  či kópia nevznikla až po odobratí, sa z denníka nedá zistiť.
- Priečinok na poslednej možnej verzii (2147483647, vie ju zapísať člen s právom
  zápisu) ostane pod starým kľúčom a zariadenie, ktoré re-key robilo, ho
  neukáže; `sezam push`, `sezam status` aj stránka ho pomenujú (rekey-net).
- Člen, ktorý y napísal, no Fin už len číta a v Ops píše: jeho desktop chce y
  po presune vrátiť do Fin a server to odmietne. Ostane konflikt; „použiť
  serverovú verziu“ ho vyrieši, nič sa nestratí.
- „Keep my changes“ na webe pri zmene, ktorá vznikla pred presunom, ju
  zapečatí kľúčom priečinka, v ktorom položka je teraz: presun mohol byť
  skutočný. Potvrdenie preto menuje položky, ktoré tým získajú nových
  čitateľov.
- Priečinok Sub ostane v Ops prázdny, kým ho admin nepresunie. Podpriečinky
  idú do Fin aj s obsahom, položky priamo pod Fin.
- Telefón položku s kľúčom iného priečinka neukáže (dáta drží ďalej).
- Pravidlo jednej položky s jedným kľúčom je v troch klientoch; patrí do
  jadra (`sealing_dek_id`), rovnako ako odmietnutie presunu vlastného
  priečinka účtu, ktorý podpísal iný účet.
- Položka s poškodeným obsahom pod kľúčom priečinka (vie ju zapísať člen s
  právom zápisu aj na poctivom serveri) jeho re-key nezastaví, ani keď ju
  žiadne zariadenie neukáže. Ostane pod starým kľúčom; v strome priečinka ju
  aplikácia pomenuje (rekey-net).
- Strom servera, ktorý zariadenie odmieta (staršie, aj na `bfc33ec`; treba
  člena s právom zápisu a server, ktorý s ním spolupracuje): notebook drží
  priečinky vo Fin a server ich má inde, v reťazi na hranici hĺbky alebo s
  hlbokou vetvou, ktorú notebook nikdy nemal. Sú z jeho vlastného stromu Fin,
  takže sú v re-keyi, a server ich odmieta („more than 64 folders“). Re-key
  ide bez nich a ony po ňom (rekey-net); odobratie dobehne.
- Ak server odmietnutú kópiu podá raz a potom vráti poctivý riadok bez toho,
  aby ho znova podal, re-key desktopu stavia na kópii, ktorú server už nemá,
  a server ho odmieta. Cesta von: `sezam abandon-rekey`, úplná
  resynchronizácia a odobratie znova. Web takú položku z re-keyu vynechá.
- Položku, ktorú iný člen s právom zápisu do Ops zapísal do podpriečinka, kým
  bol v Ops, nesie podpriečinok so sebou do Fin pod kľúčom Ops. Admin
  svoju vráti do Ops desktop hneď; ostatné až po ďalšom re-keyi Ops.
- Kópie odložené na webe sú v jednom prehliadači. Keď ho admin medzi re-keyom
  a návratom vymaže, vráti ich najbližší push desktopu, ktorý ich pred
  re-keyom stiahol; inak ostanú pod starým kľúčom.
- Zmazanie položky pod kľúčom iného priečinka web odmietne ako úpravu;
  najprv ju treba presunúť.
- Ak všetci čitatelia Ops smú čítať aj Fin (napríklad Ops má len Carol a
  admina), nasleduje notebook aj podvrhnutý podpísaný presun: nikto nový x
  neprečíta, ale Alice o ňu príde, kým admin Sub nevráti do Fin.
- Skutočný presun priečinka s položkou, ktorú iné zariadenie zapísalo offline:
  ide do Fin (admin: do svojho koreňa, ak bola pod jeho vlastným kľúčom), nie
  s priečinkom, ak by v novom priečinku získala nových čitateľov. To isté sa
  stane, keď presun druhého zariadenia dorazí bez položiek (prerušený push):
  notebook vráti x do Fin a druhému zariadeniu ohlási konflikt. Nič sa
  nestratí, položku treba presunúť.
- Úpravu, ktorú admin urobil na desktope v Ops na položke pod kľúčom Fin,
  server nevezme. Môže patriť jedným aj druhým čitateľom, preto ju re-key do
  Fin nevráti: po výmene kľúčov čaká s dôvodom a neodíde ani čitateľom Fin,
  ani Ops. Kým ju admin nepresunie, Alice položku neprečíta. Presun do Fin (alebo
  do priečinka, kde už je, pre čitateľov Ops) to vyrieši.

Testy: `tests/test_r13_r2_launder.py`, `tests/test_r13_r2_launder_review1.py`,
`tests/test_r13_r2_launder_review2.py`, `tests/test_r13_r2_launder_review3.py`,
`tests/test_r13_r2_home.py`, `tests/test_r13_edit_vs_move.py`,
`tests/test_r13_r2_launder_phone.py` (skutočný
server), `mobile/test/team_log_client_test.dart`, mutanty RL22 až RL140 (tie, čo
platia aj po r2-home a rekey-net) a RH1 až RH82 (bez RH34 a RH65), EM1 až EM37.
