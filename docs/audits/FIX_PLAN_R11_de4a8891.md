# Zadanie opráv po review č. 11 (de4a8891)

Pre inštanciu, ktorá opravuje. Review prebehla 2026-12-04 na `main` de4a8891.

Výsledok review:
- celá sada testov: 6333 prešlo, 0 zlyhalo;
- `cargo test`: 130 prešlo;
- Docker image sa zostaví a naštartuje;
- nálezy z review č. 10 sú takmer všetky opravené.

Nižšie je zoznam toho, čo treba opraviť, a toho, čo **neriešiť**.

Popisy sú na úrovni chyby, miesta a očakávaného správania. Repozitár je verejný, preto tu nie sú hotové postupy zneužitia. Červený test si napíš podľa časti „Akceptácia“.

---

## 0. Pravidlá pre túto sériu

1. **Žiadna spätná kompatibilita.** Projekt je vo vývoji a nikto ho nepoužíva.
   - Nerieš upgrade zo starších verzií, starých klientov proti novému serveru ani migrácie starých trezorov.
   - Kód, ktorý existuje len kvôli starým verziám, **zmaž** (časť 3).
   - Ak má vlastník testovacie trezory zo starších verzií, po tejto sérii ich vytvorí znova.
2. **Postup podľa `docs/ROOT_CAUSE_PLAN.md`, časti 4 a 6:**
   - najprv červený test;
   - v commite `Red on <rodičovský sha>: python -m pytest ...`;
   - checklist 1.–9.
3. **Freeze.** Žiadne nové funkcie ani nové núdzové cesty.
4. **Rozhodnutie patrí do jadra (INV-9).**
   - Ak oprava vyžaduje nové rozhodnutie (čo je odmietnuté, čo sa exportuje, kedy server „išiel späť“), pridaj ho do `core/` ako operáciu s vektormi v `tests/vectors/`.
   - Klienti ho len volajú.
   - Nepridávaj tú istú podmienku do troch klientov.
5. **Každý nález = jeden commit (alebo malá séria) s jeho ID** (`R11-P0-1` …), aby sa dal v ďalšej review dohľadať.
6. **Na konci séria behov:**
   - celé suite;
   - ručne `stateful-deep` a `stateful-phone` na HEAD;
   - všetky seedy a bloby z časti 2.6.
   - Výsledok zapíš do `docs/ZNAME_OBMEDZENIA.md`.

---

## 1. NERIEŠIŤ (vedome vynechané)

| Čo | Prečo |
|---|---|
| Zamknutie nového zariadenia po upgrade, ak používateľ rotoval identitu na c02cc47 (vouchery sa stavajú len z `held_signed`, ktorá je po upgrade prázdna) | upgrade zo starých verzií sa nerieši |
| Starý desktop proti novému serveru (`400 invalid_key_vouchers` pre v1 zoznamy) | starí klienti sa neriešia |
| Podpriečinky členov zo starých klientov s DEK viazaným na priečinok (server ich odmieta, klient to skúša donekonečna) | starí klienti |
| RC1 #525 (upraviť smie len autor) na objektoch spred upgradu | upgrade |
| UX migrácie organizácie bez team logu (S6) | stačí, že zlyhá bezpečne |
| Balenie vydania: tagy, zosúladenie verzií, release workflow, checksumy, podpisy, návod na upgrade a rollback | až pri prvom ostrom vydaní; vtedy zaviesť aj test N-1 → N (časť 5) |
| Starý dynamic-DNS host vo verejnej histórii | rieši vlastník (premenovať host), nie kód |

---

## 2. P0: opraviť pred čímkoľvek ďalším

Strata dát alebo obídenie bezpečnostnej brzdy, vždy v čistej novej verzii.

### R11-P0-1 Web, pravidlo (b): potvrdenie obnovy servera zmaže už odoslané zápisy bez súboru

- **Kde:** `web/static/js/app.js` `dropWebUnsentForServerState` (~2807) a volania pri obnove a full resyncu (~2798, ~2994, ~3331).
- **Chyba:** exportuje sa len `state.outbox`.
  - Zápisy, ktoré stránka odoslala a server ich potom stratil (obnova zo zálohy), stránka zahodí bez stiahnutého súboru.
  - Je to v rozpore s `docs/ZNAME_OBMEDZENIA.md`, krok 3 („čo server stratil … sa uloží do súboru“).
  - Rovnako sa bez exportu zahodia importované zmeny, ktoré skončili v `syncConflicts`.
- **Oprava:**
  - Pred prevzatím stavu servera exportovať všetko, čo stránka drží a server nemá alebo má staršie: vlastné podpísané držané kópie, outbox, odložené tímové zmeny, konflikty.
  - Exportovať aj kľúče potrebné na ich otvorenie, zabalené pod KEK.
  - Rozhodnutie „čo server nemá“ urobiť v jadre (porovnanie held vs. served).
- **Akceptácia:**
  1. Stránka zapíše a odošle F, f1, c1 a úpravu r1.
  2. Server sa obnoví zo staršej zálohy a používateľ potvrdí.
  3. Stiahne sa súbor so všetkými štyrmi.
  4. Import ich vráti na server a desktop aj druhá karta ich prečítajú.
  - Mutant „rule (b) bez exportu“ (app.js ~2809) musí zomrieť; pridaj ho do `scripts/mutants.py`.

### R11-P0-2 Web, kľúč priečinka (#530): položka môže skončiť nečitateľná na všetkých zariadeniach

- **Kde:** `app.js` `pushFolderKey` (~10425–10483) a import (~2730–2760, preskakuje `dek`).
- **Chyba:**
  - Zlyhanie pri odoslaní kľúča sa zachytí, a priečinok aj položky pod ním napriek tomu odídu.
  - Kľúč zostane v rade aj po ďalšom uložení.
  - Import zálohy kľúč preskočí, takže položka je na serveri pod kľúčom, ktorý nikto nemá.
  - Tlačidlo Retry sa ukáže len pri konfliktoch.
- **Oprava:**
  - Kľúč priečinka, priečinok a položky pod ním poslať v jednej atomickej požiadavke.
  - Nikdy neposlať objekt zapečatený kľúčom, ktorý server ešte neprijal.
  - Import nech prijme vlastné podpísané `dek` objekty, ktoré otvorí aktuálny KEK.
  - Retry ponúknuť pri každom neprázdnom rade.
- **Akceptácia:**
  - Jedna odpoveď 503 na odoslanie kľúča: na serveri nie je nič pod tým kľúčom, kým kľúč neprejde. Potom desktop f1 prečíta.
  - Priečinok a položka vytvorené offline, obnova servera, import: f1 je čitateľná v tej istej karte, v novej karte aj na desktope.

### R11-P0-3 Mobil, pravidlo (b): záloha sa po ďalšom syncu nedá prečítať

- **Kde:**
  - `mobile/lib/services/vault_service.dart` `keepKeysOfUnsent` (~2712–2750, `removeWhere` ~2733);
  - `sync_service.dart` `_fullResync` (~1679–1697), `_pull` (~1707), `_exportDirtyObjects` (~1638);
  - `rekeyLocalVault` (~1332–1356).
- **Chyba:**
  - Full resync si ponechá kľúče neodoslaných riadkov a zmaže outbox.
  - Najbližší pull nenájde žiadne neodoslané riadky a ponechané kľúče zmaže.
  - Export kľúče neobsahuje, takže import potom hlási „cannot be read or written here“.
  - Zmena hesla má rovnaký efekt: ponechané kľúče a kľúče v exporte zostanú zabalené pod starým KEK.
  - Export navyše obsahuje len neodoslané riadky, nie to, čo server stratil (rovnaká medzera ako R11-P0-1).
- **Oprava:**
  - Kľúče patria do exportu, zabalené pod KEK. Alternatíva: `keepKeysOfUnsent` nesmie mazať kľúče, ktoré uložený export potrebuje.
  - `rekeyLocalVault` prebalí ponechané kľúče a kľúče v exportoch.
  - Exportovať aj to, čo server stratil (spoločné rozhodnutie v jadre z R11-P0-1).
- **Akceptácia (Dart test):**
  1. Neodoslané položky pod tímovým kľúčom, ktorého re-key a obálku obnovený server stratil.
  2. Full resync, potom bežný sync.
  3. Import → položky čitateľné a odoslané.
  - Ten istý test so zmenou hesla medzi krokmi 2 a 3 musí tiež prejsť.

### R11-P0-4 „Server išiel späť“ je akcia INV-8 na všetkých klientoch

- **Kde:**
  - desktop: `src/sezam/vault/sync_pull.py` (~173–216, nastavuje `SERVER_ROLLBACK_META`), `pending_states.py` (~570), `sync_push.py`, `cli.py` (pull, push, restore, status);
  - web: `app.js` (~2956 `err.message.includes('410')`, ~2991, ~3328, `window.confirm`);
  - mobil: `vault_screen.dart` (~195, ~383–415), `sync_service.dart` (~1738–1800).
- **Chyba:**
  - Jedna nepodpísaná odpoveď (nižší `head_commit_seq`, iný `check_token`, alebo 410) nastaví trvalý príznak a jediná cesta von je full resync.
  - Na webe a v mobile na to stačí jedno potvrdenie bez hesla a bez upozornenia, že môže ísť o útok.
  - Web pozná 410 podľa textu chyby (spustilo ho aj „84102“).
  - Desktop napriek príznaku stále posiela push, hoci `pending_states` hovorí „neither pulls nor pushes“.
  - `sezam restore` kópie obnoví aj príznak, takže sa to zacyklí.
  - `pull` a `push` pri odmietnutí končia s exit 0 a `status` radí „sezam push“.
  - Zariadenie offline dlhšie ako GC tombstonov (90 dní) dostane 410 a rovnaké odloženie práce, hoci server nikam nešiel.
- **Oprava:**
  - Rozhodnutie „server išiel späť“ v jadre (gate).
    - Jedna odpoveď nestačí: vyžaduj opakované potvrdenie (nový fetch headu) alebo nesúlad s uloženým checkpointom.
    - Neskoršia konzistentná odpoveď príznak zruší.
  - Push blokovaný rovnako ako pull.
  - Potvrdenie full resyncu (desktop, web aj mobil) vyžaduje heslo a text, ktorý hovorí, že môže ísť o útok alebo zastaranú repliku.
  - Web: `gone` iba pri `resp.status === 410`.
  - 410 z GC pri nezmenenom `check_token`: neodoslané zmeny ponechať a poslať znova, neodkladať ich.
  - Desktop:
    - `sezam restore` kópie neobnoví príznak, alebo pribudne `sezam import-unsent COPY`, ktorý zaradí zápisy proti aktuálnemu serveru;
    - nenulový exit kód pri odmietnutí;
    - opraviť text `status`.
- **Akceptácia:**
  - Jedna odpoveď so zníženým headom, potom poctivé odpovede: žiadny trvalý stav a nič sa neodloží (desktop, web, mobil).
  - Potvrdenie bez hesla je odmietnuté.
  - Chyba 502 s „410“ v texte nič nespustí.
  - Restore kópie a import: zápisy odídu.

### R11-P0-5 AI kill switch nezávislý od SQLite

- **Kde:**
  - `src/sezam/mcp/control.py` `pull_brake` (~883–910, `ai_access.disable`);
  - `src/sezam/vault/ai_access.py` (~463);
  - `src/sezam/mcp/broker.py` (~279–282);
  - `src/sezam/cli.py` (~4084–4097);
  - `src/sezam/vault/crud.py` (~897, ~1490), `agent_sessions.py` (~88);
  - `gui/ai_switch.py` (~141–144).
- **Chyba:**
  - Keď iný proces drží SQLite zápisovú transakciu na `sezam.db`, `ai off` skončí s chybou `database is locked`. „Off“ je len v pamäti brokerov a reštartovaný `mcp-serve` AI znova obslúži.
  - Pri držanom `<db>.write` zámku CLI 4–6 minút nič nevypíše, potom spadne a shell agenta prežije.
  - `test_r17_n3` to skrýva s `DEFAULT_TIMEOUT=2` a bez prihlásení agenta.
  - GUI kotví „off“ pred ukončením prihlásení agenta a zdieľa worker s ďalšími úlohami, takže tlačidlo môže nereagovať.
- **Oprava:**
  - Trvalé „off“ nesmie závisieť od zápisu do SQLite. Napríklad súbor-značka „off“ (append-only, chránený MAC-om), ktorú každý broker kontroluje pri štarte a pri každom volaní, a pri chybe odmietne. Do vaultu sa „off“ zapíše neskôr.
  - Vypísať „AI access is OFF“ hneď po brzde.
  - Práca po brzde (unlock, audit, `read_entry`) s krátkymi timeoutmi (2–5 s); prihlásenia agenta ukončiť bez zápisu do vaultu (audit zaradiť do fronty).
  - V GUI najprv ukončiť prihlásenia, potom kotviť; brzda vo vlastnom workeri.
- **Akceptácia (skutočné timeouty, živý shell agenta):**
  - Pri držanej SQLite zápisovej transakcii aj pri držanom `<db>.write`:
    - po `ai off` a reštarte brokera je AI odmietnutá;
    - shell agenta skončí do 2 s;
    - CLI skončí do niekoľkých sekúnd s exit 0.

### R11-P0-6 Červené bežné scenáre z nočných behov a z review

Podľa vlastného pravidla v `ZNAME_OBMEDZENIA.md` sa bežné scenáre opravujú. Ostatné zapíš do zoznamu s dôvodom. Bloby (Hypothesis 6.170.15) prehraj cez `@reproduce_failure` alebo `property_seeds`.

**Nočný beh 47257938954 na de4a889 (stateful-deep / stateful-phone):**

- SecondAdminMachine: **A nevie dešifrovať** („No authorized team envelope / DEK not found“). Bežný scenár, opraviť.
  `AXichZBNC8JADEQzFQVRVPDrUOpRRC8WvQhFef4qf34T16oHF3dgExZeZifGgwVrw2XMRYGJxuTyIz0vpRpKD13HlJrCuDKmJ0pZx/0DJxwRMho2Ybn9WObR1BoDVoGOxFnuXL7QLPuFxocdHVJRW3R3LmLpY5QJzcGXo1jPLhCvN/aKuLPfcd8ZT/SxFqepE/Q=`
- SecondAdminMachine: m6 nikdy neodoslal 3 objekty.
  `AXicjVDLCsJADEyKBUUvalV604MPLIIPxHpzlIqf5Oc7m431AYKENN3JTmaygjsyjAQMQV+RMHoiqsxQ+PHC1LqBMjIyTBV7LN8ZTvliOIwOCghcUD23uLJl0EBxkNcNWkoZ/1lKAmOtmHEqbJ5XFWxsXCHP8w0T+xe0UEqkzu1O1/Ex2nYeapiZ+74nHJVUN1AvrAZ8bhwXzlBRMQ3s6CE3/V1csSGogt4qdC4BaQoWfA6zHgRTxZlO5Icen5Nu9QGZkCVG`
- TeamLogMachine: člen m6 prišiel o zdieľaný priečinok (žiadna živá obálka).
  `AXiclZDdSoJREEX39jPRUEJEUyzzzotMkYqy0FpdRO//RM3o0cCLovPD2exh1swZ8cUNMzNBFnFk2hLDUOKFO/POrSXllWPpuHzwfgybHvPMXQdhzxgoyaJGJ70osjTXvLL9jWudcMdkc8HZZv4B/8iUTzP8C7XzeKKkfUT5RdEr78DM/9ONqcRbIfTNc5FXRzWNfUZ9n0ZLXFBxmcGaOM8/bHImVcZEg3vRzOH0zCiMh5hUYiZ0ixrF62+PNiKz`
- TeamLogMachine (stateful-phone, `SEZAM_SM_PHONE=1`): **zmena používateľa webu sa stratila bez konfliktu**. Bežný scenár, opraviť.
  `AXicbZHrSgNRDIQz3XpXtEUQsSD2j3hBtNSKIq0fKPgGvv+bmEvXZbHsOSEnk0wmWeMHxBZ7zMyUX5wyeVVeBteAPP0UM/a54Frc9kq7yl5h4Yy4w7ylov5e7AaBI345sAg+Gvny+HEinnUo3pm3dPqnr+uyluGlNyTdi3X9VjyxDMfPQFwlkH3dTngQ3232wNjmmcYzx1bvhRiKqYU/C4xRDrlh8rC+lmRqapy5lZ438SHnPtpYyzRyPlOIKDHebulNGXYkufavCK4C3uHMasIJl5yI81qE2j/WX9Xfxnh1uibk6RdwBSko`

**Lokálne behy review (Node 24 pre web tab):**

- SyncMachine **11041204**: zmena stratená bez konfliktu po full resyncu (cesta von zo stavu `held_for_retired_key`, pozri R11-P1-5).
  `AXichVKLTgIxENw9RIMCgi/MhajgBaKRqKeCAQ2ZD/PfnVnKM1HSu23TdmZnZ2v4wQxjNGGmr4NrNBwddzOLXyv+EZezIjLUEZgHFxy1BWYbhAIMXZw63g1VZAyEvDkuHQdctUTE+cXRtgXfHK+4cO6IasVoiXFHRRMjVJSjxIeUDLdRvkYlUFSFNr7hrDUTw+NCyty4RaZ7p+C+6Wwkddz6JPnQcbRJjjPdYGFTPC0d2/UsxG6kPWRignL06Hn/T6nbWo/RF2gSIr+cix6K/VhBjRi2oCt790FStipaqniCemoHe3USZkxligaPb6OBeWr6RpNwo6sFrgIySByzsFarOJF5QdOQeyVCDR9GagFHvIkyXoelWMO5S1QW2Z9Zmm6hYmxjnu40cedMoKxjbg/+L3ltMcn8FzRXOyY=`
- TeamLogMachine **20261204**: rovnaký vzor.
  `AXichVHZCsIwEJypoojgi+CJYPF4UBHFFxUUxvv/v8hNthFBxS5k00nn2AYaqUtdIWgqQD0NVKfWIN4f2muBMC2MKNTVyti2OWpDLQoyv7PxEolkqKamaOYQY6VuWD+gXkwdkjFDnzieBYmKOlTjwxbKXallRmNn2u5uR574TBt4C2UujPjxXmU7ahd2J82RAkWsBM2QkmbBP4xBT5jj1+Rvvy2N/kiDRSvqBrjPMuLQUBdqRx34X7ZYPaBXFq+nyidcUCVh`
- SecondAdminMachine **31415**: aktívny člen s prístupom má na serveri zmazané všetky obálky, hoci priečinok žije („Dropped the pending re-key for member None“ po odovzdaní roly a konflikte „keep server“).
  `AXicnVDLCgJBDEtcFQ+KDwRB8bAeRPTgAxREhM3J//8j084ueJZh2jTtNO1AH1WALhBESGD6ua3MP6hVEou0DncI/q6bHfSEeupDH2qgVwQ9qNJGS53pAhTDDhWKYOvxe13mLrMQGusUE+XpxM8lNpowtBhKI6fLhOvEW9XtI9LpqQ74Z4xajXcxOLLsaPgOPTe+ZvuhGsSy+/ypmCu97xcgyB1d`
- SecondAdminMachine **424243** (2 pády: m7 prišiel o zdieľaný priečinok po súbehu obnovy logu; synchronizácia sa nikdy neustáli po re-signe uniknutým kľúčom a `resolve_conflicts`).
  `AXicVU/NCsJgDEvncOhAESYMBQ+CB0VERFCPUWG+/xOZdPPgV762IekfGAyAV2TCXUYW4MyZmMXAnMDCuGILx5c8J2ZWLIXP5oU6xFDRAdYYKpmTiOj1DU31fbbBscIjwVK/zpLjMO7jQcEKvIOlmTqVax7Q7zqSad+GeyiT4O2pcP1TF3ADv5Bl+Lm/x1u2ghtVvOTpbjX1tCK+ZxEeEQ==`
  `AXicfU5BCgJBDEtnBdEFRdiDuOBB8LAioiKIx6iw/v9Fpu14dQbahLRJQdAA3tQEuI/OAi4cSVlV5QQW51Ou4f2lypkrG07Ez66LjbC6MQII+0hYkjDL+Y4upc8uKvjwEghsY+tYEz/h8lM9qw3c84A8t9HXyR0HCGn1nT6SnwG2+P94SfN7DXJ2TSy3uQcW+wIxNx8X`
- TeamLogMachine **777001** a SyncMachine **515151**: AI „off“ sa nedá ukotviť na serveri, keď iné zariadenie toho istého účtu rotovalo identitu („Local key epoch is stale“). Lokálne „off“ platí. Nižšia priorita, stačí zapísať.
  `AXicY3CUcxRicARCBkcbR0EoS53BkZHBEcgC80AUIxDbOhqA5IEyRo6WUJXMQOwAZUMhWAUIQvQDADQyCyk=`
  `AXicbZDBCsJADESTiqCIFRGkF8WL6EGrUkUPpfD+/6dM1ljWIhuSSWYm7K7QUnIS7AhNqo5mg/6uvJj/kLssL4I5SDg+rfbiKoSrlK/Bb01iouCW3lkd8+AsjJxpksKnJTUXZS+iKrbYIi/q4Dthwto9N9s1pfpjyTwaQaf9LziyyZNOAm6ohYJCOKrfbqBsxV/+Bji4H58=`

**Akceptácia:** každý blob buď prechádza, alebo je v `ZNAME_OBMEDZENIA.md` s odôvodnením, prečo to nie je bežný scenár. „A nevie dešifrovať“ a „zmena z webu stratená bez konfliktu“ musia prechádzať.

---

## 3. Zmazať kód pre staré verzie (S5/S6)

Keďže staré verzie nikto nepoužíva, tieto cesty sú len povrch navyše. Pred zmazaním over, že nová cesta je pokrytá testom.

- `src/sezam/vault/sync_vouchers.py`:
  - `legacy_post_allowed` (~55) a `_post_legacy_vouchers` (~369–405);
  - prijímanie v1 zoznamov voucherov na serveri a na klientoch.
- `core/src/formats.rs` `state_hash(..., legacy)` (~120–151): ponechať len v2; checkpointy v starom formáte sa neprijímajú.
- Zvyšky režimu bez logu:
  - `src/sezam/vault/sync_writers.py` `NO_LOG_WRITES_META` (~65, ~124);
  - `server/app/unsigned_fields.py` `_NO_LOG_GRANT` (~53, ~220). Odkazuje na `write_grant`, ktorý už neexistuje, a pole `PullObject.access_level` je stále DECIDES.
  - Ráčna `no_log_and_pre_log` nech chytá aj tieto mená (dnes hľadá len `\bNO_LOG\b`).
- Migrácie a vetvy, ktoré dopĺňajú tabuľky alebo meta do trezorov spred aktuálnej schémy: nová schéma je jediná. Starý trezor sa odmietne so správou „vytvor znova“.

**Akceptácia:** celé suite zelené; metriky v `docs/METRICS_RATCHET.json` klesnú a baseline sa zníži.

---

## 4. P1: bezpečnosť a robustnosť (po P0)

### R11-P1-1 Jadro: pri hĺbke 64 sa autorita otvorí (fail-open)

- **Kde:** `core/src/authority.rs` `decide()` (~426–474, `MAX_DEPTH` ~33).
- **Chyba:** pri `depth >= MAX_DEPTH` sa rodič zahodí a `let Some(parent) = parent else { return false; }` vráti „povolené“, ešte pred kontrolami H5/H6 a osobného stromu. Výsledok sa uloží do cache.
  - Web a mobil posielajú objekty v poradí zo servera, takže reťaz dlhšia ako 64 priečinkov pustí jeden cudzí priečinok.
- **Oprava:**
  - Pri dosiahnutí limitu odmietnuť.
  - Jadro nech si objekty samo zoradí od rodičov, aby nezáležalo na poradí od servera alebo z DB.
- **Akceptácia:** vektor s reťazou dlhšou ako 64 v serverovom poradí je odmietnutý na všetkých stranách; mutant v `scripts/mutants.py`.

### R11-P1-2 Server: drahé overovanie pred lacným odmietnutím, bez prihlásenia

- **Kde:**
  - `server/app/routers/auth.py` rejoin: `identity_archives.checked` (~418) beží pred `_rejoin_keys_logged` (~425);
  - bootstrap-reseed (~295) pred „Server already has users“.
- **Chyba:** až 64 archívov (Ed25519 a volanie jadra) na event loope pre ľubovoľné meno. Výzva sa míňa len pri úspechu, takže sa dá použiť opakovane.
- **Oprava:** najprv lacné odmietnutia; výzvu spotrebovať alebo obmedziť ešte pred drahou prácou; `checked` spúšťať v threade.
- **Akceptácia:** request s 64 archívmi na meno, ktoré log nedrží, odmietnutý bez overovania archívov; latencia `/health` sa pri súbežných requestoch nezhorší.

### R11-P1-3 Import neodoslaných zmien neoveruje podpisy (mobil, preveriť aj web a desktop)

- **Kde:** `mobile/lib/services/vault_service.dart` (~1858–2060), `unsent_changes.dart` (~79–107); web import v `app.js` (~2730–2760); desktop `sezam restore`.
- **Chyba:**
  - `parent_ref`, `base_version`/`base_hash` a `write_policy` nie sú pokryté AAD payloadu a `client_signature` riadkov sa nekontroluje.
  - Upravený súbor vie osobnú položku presunúť do tímového priečinka (prešifruje sa tímovým kľúčom) alebo nastaviť `write_policy: shared`.
- **Oprava:**
  - Overiť podpis každého riadku proti vlastnému key ringu cez všetky podpísané polia (operácia jadra).
  - Neprejsť nič, čo neoverí.
  - Nikdy nepresunúť položku do tímového priečinka podľa údajov zo súboru.
  - `write_policy` brať z jadra alebo logu, nie zo súboru.
- **Akceptácia:** súbor so zmeneným `parent_ref` alebo `write_policy` je odmietnutý na všetkých troch klientoch.

### R11-P1-4 Výpadok voucherov alebo kľúčov stále zamyká (web, mobil)

- **Kde:**
  - web `app.js` (~3209–3213, `fetchVouchedEntries` ~9493–9510);
  - mobil `sync_service.dart` (`_checkResponse` ~590 v `listsOf` ~1979–1983, slučka ~2101), `key_vouchers.dart` (~28, split ~543 a ~669), jadro `formats.rs` `id_bytes` (~26, prijíma `:`).
- **Chyba:**
  - Web: bez team logu a bez zoznamu voucherov sa vrátia `REJECT` aj pre vlastné objekty účtu a vault sa neodomkne.
  - Mobil: zlyhaný fetch voucherov preruší celý pull a id s `:` vyhodí `StateError`.
- **Oprava:** pravidlo zlyhania podpisovateľa v jadre platí aj pre „zoznam voucherov nedostupný“ (s logom aj bez neho). Objekty toho podpisovateľa sa zadržia, tím sa odmietne, vlastné objekty sa nikdy neodmietnu. Id validovať v jadre (`[0-9A-Za-z]{26}`).
- **Akceptácia:** 503 na `/key-vouchers` (aj spolu s 503 na `/api/team-log`) po rotácii: vault sa otvorí a vlastný osobný strom je čitateľný (web aj mobil).

### R11-P1-5 Desktop: cesta von zo stavu `held_for_retired_key` je full resync, ktorý zahodí prácu

- **Kde:** `src/sezam/vault/pending_states.py` (~801–815).
- **Oprava:** cesta von, ktorá zahodí len zadržané objekty a neodoslanú prácu ponechá. Server, ktorý servíruje kópie podpísané vyradeným kľúčom, nesmie vedieť vynútiť stratu práce. Súvisí so seedmi 11041204 a 20261204.

### R11-P1-6 Transakcie a pády jadra

- **Desktop:** 18 ručných blokov `begin()` s `except Exception: rollback` (napr. `sync_pull.py` ~546–574, `sync_push.py` ~892–1060, `sync_resync.py` ~360–545, `reseed.py` ~462–493). `PanicException` z PyO3 aj Ctrl-C nechajú transakciu otvorenú. Treba `except BaseException: rollback; raise`.
- **Server:** `server/app/database.py` `transaction()` (~803/811), to isté.
- **Jadro:**
  - `catch_unwind` na vstupe `json::call` vo všetkých troch väzbách (PyO3, WASM, FFI), ktorý vráti `{"error":"internal"}`.
  - `checked_add` alebo odmietnutie na šiestich miestach s pretečením: `teamlog/replay.rs` ~148, `teamlog/rules.rs` ~349, `teamlog/resolve.rs` ~14, `revive.rs` ~45, `formats.rs` ~62 a ~77.
- **Mobil:**
  - `sync_service.dart` (~3033–3038) chytá len `Exception`, ale `syncCore` hádže `StateError` (`sync_core.dart` ~70). Odmietnutia jadra mapovať na vlastný typ `Exception`.
  - `opPtr` uniká, keď `jsonEncode` vyhodí výnimku (`sync_core.dart` ~61).
  - Pri štarte zavolať operáciu `version` a porovnať ju s Dart väzbami.

### R11-P1-7 Kópie trezoru pred full resyncom (desktop)

- **Kde:** `src/sezam/vault/snapshots.py` (~86, ~202, `.restore-*` ~255), `db.py` (~618).
- **Chyba:** `<ts>-unsent-before-full-resync.db` sa nikdy nemažú a `drop_snapshots_of_other_passwords` ich nepokrýva, takže staré heslo stále otvorí aktuálne kľúče. Ostáva aj WAL režim.
- **Oprava:** mazať ich spolu s `.restore-*`, zahodiť pri zmene hesla, zapisovať s `journal_mode=DELETE`.

### R11-P1-8 AI: kontrola sshd len pre 127.0.0.1

- **Kde:** `src/sezam/mcp/host_setup.py` (~302).
- **Chyba:** skorší `Match Address …` v `sshd_config` ponechá pre vzdialené prihlásenia `authorized_keys` aj forwarding a kontrola napriek tomu prejde.
- **Oprava:** blok Sezam cez `Include` na začiatok konfigurácie, alebo odmietnuť, ak mu predchádza akýkoľvek `Match` iný ako `User`. `sshd -T` spúšťať s viacerými adresami a kontrolovať aj `PermitUserEnvironment`.

### R11-P1-9 Server: S6 vracia holé 403 namiesto 409 `team_log_required`

- **Kde:** `server/app/dependencies.py` `require_admin` (~219–222) zastaví požiadavku skôr, než `_require_team_log` (`routers/users.py` ~43) stihne odpovedať.
- **Oprava:** zakladateľ s viacerými účtami a bez logu dostane 409 s kódom. Web a mobil zobrazia radu `team-log init`.

---

## 5. P2: štruktúra a proces

1. **Dokončiť S3 (logika okolo jadra je stále trikrát):**
   - dôvera v zakladateľa a log: `team_log_state.py` (~625, ~658), `app.js` `webFounderLineage`/`webTeamLogTrusted` (~9142–9167), `team_log_client.dart` (~383, ~400; genesis číta cez surový `jsonDecode`);
   - kto smie vouchovať: `sync_vouchers.py` (~198), `app.js` (~3182), `sync_service.dart` (~1975–2020);
   - server: `team_log.py` `_own_rotations` (~640), `_uploader_team_admin` (~705), `personal_tree.py`;
   - web: `folderTreeOwner`/`keyAuthors`/`nearestFolderDekId` (`app.js` ~10057–10300, číta nepodpísaný `scope`).
2. **Ráčna implementácií:**
   - Dnes hľadá mená. Zo 14 vložených kópií pravidla neodhalila 11. `CALLS_CORE` berie akékoľvek `call(` ako „volá jadro“.
   - Nahradiť diferenciálnym testom: každá klientska funkcia z tabuľky CORE_UNIFICATION sa spustí proti jadru na vektoroch.
3. **Baseline metrík** v `docs/METRICS_RATCHET.json` boli nastavené až po náraste. Vrátiť ich na úroveň c02cc47 a ďalej znižovať. Počet `except Exception` podľa doterajšieho počítania stúpol zo 167 na 170.
4. **Mutanty do `scripts/mutants.py` a ich podmnožina v push jobe `python`:**
   - O12w: `webTeamLogRefusal`, keď z akejkoľvek chyby urobí `log_gone`;
   - N1d a N1w: zoznam voucherov ktoréhokoľvek aktívneho člena platí (`sync_vouchers.py` ~198, `app.js` ~3182);
   - N7b: prihlásenie z cache berie identitu z odpovede verify (`app.js` ~1583);
   - rb1 (R11-P0-1);
   - MAX_DEPTH (R11-P1-1).
   - Mutanty jadra spúšťať aj proti Python a web vektorovým testom, nielen cez `cargo test`.
5. **Commit disciplína:**
   - Job `commits` kontroluje len rozsah pushu: 749fe164 odstránil assert bez riadku Oracle a zostal na main.
   - 68e87364 a 78828a31 uvádzajú sha, ktorý nie je ich rodič.
   - Uvoľnenie modelu cez výnimky (32ffff89) a ddb8b097 nemajú riadok Oracle ani Mutant.
   - „Red“, ktorý padá len na neexistujúcom mene funkcie (519737e8), sa nemá počítať.
6. **Menšie veci, ak je čas:**
   - web: hlava `seq: 2.0` (`teamlog.js` ~44, nech head parsuje jadro);
   - `pull.rs` ~160: prázdny hash znamená „neznáme“, nie Same;
   - `state_hash` nech pokrýva aj `object_type` a `target_user_id`;
   - NFC normalizácia hesla v jadre (`canonical_password`) s vektormi pre Unicode 16;
   - `build_web.py` s `cargo build --locked`;
   - zvyšky z W6: `_web_shell` lru_cache, verzia argon2 workera, starý KEK nevymazaný (`app.js` ~8429), `claimClipboard` pre pozvánku a TOTP, scope `sw.js`, `?invite=`/`#g=` cez `replaceState`, catch org recovery nech vymaže token a KEK;
   - desktop E5: `sealed.py` 256 verzií, chmod rodičovského adresára v `db.py`, FTS po `move_node`, `EntryField` repr, DEK pri tier-2 → 1;
   - AI A3 a A4: cap dialógov na agenta, limity podľa uid, `ai status` neoverená hodnota;
   - server `_is_below` ~3 ms na objekt pod zámkom; `_require_vouched` pod zámkom.

**Neskôr, pri prvom ostrom vydaní:** zaviesť INV-11 „upgrade nikdy nezamkne“ s testom N-1 → N v CI. Trezory a server z predchádzajúceho vydania v stavoch rotácia, tím, neodoslaná práca a odmietnutý log sa otvoria novou verziou, pridá sa nové zariadenie a urobí sa full resync. Do vtedy sa upgrade nerieši (časť 1).

---

## 6. Pre vlastníka (nie pre kód)

- Branch protection: pridať `commits` a `docker` medzi povinné kontroly a vynútiť ich aj pre adminov.
- Premenovať starý dynamic-DNS host.

## 7. Hotové, keď

- Všetky P0 majú červený test, opravu a zelené CI.
- Bloby z 2.6 prechádzajú alebo sú zapísané s dôvodom.
- Ručný `stateful-deep` a `stateful-phone` na HEAD nemajú nový pád v bežnom scenári.
- Legacy z časti 3 je zmazané a metriky klesli.
- Zoznam commitov s ID nálezov je pripravený pre review č. 12.
