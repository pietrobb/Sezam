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

## Obnova servera po strate dát

Server môže prísť o dáta: obnoví sa zo zálohy, stratí tímový denník alebo sa
znova naplní z jedného zariadenia (reseed). Automatické zlučovanie so
súbežnými zmenami kľúčov na zariadeniach nie je podporované. Postup je
manuálny: admin obnoví denník a ostatné zariadenia sa znova pripoja
(`sezam pull --full-resync`, `sezam server rejoin`).

Známe pády hĺbkového testu v tejto oblasti:

| Kde | Čo sa stane |
|---|---|
| ručný beh 47009352588 (32ffff8), TeamLogMachine | Zariadenie po obnove servera zo zálohy hlási „The server went back…“ a nič nepošle, kým sa nespustí `sezam pull --full-resync`. Toto je zamýšľané správanie, test však čakal automatické ustálenie. |
| lokálny gate (seed 66), SecondAdminMachine | Server stratil denník, obnovil sa bez posledného re-key priečinka. Po plnom resyncu web nemôže vytvoriť položku v tom priečinku („sealed with another folder's team key“). |

## Súbežná rotácia identity na dvoch zariadeniach jedného účtu

| Kde | Čo sa stane |
|---|---|
| ručný beh 47009352588 (32ffff8), SecondAdminMachine | Zariadenie A rotuje identitu, odpoveď sa stratí. Zariadenie B prevezme kľúče a pošle zmeny. Ďalší push z A skončí chybou 409 „Atomic batch conflict“. |
| ručný beh 47009352588 (32ffff8), SecondAdminMachine | Po rotácii na inom zariadení B nevypne AI („Local key epoch is stale“), kým sa neprihlási aktuálnym heslom. Hláška vedie k riešeniu. |

## Opravené z hĺbkového testu v RC1

- Člen s právom zápisu mohol na desktope upraviť adminovu položku v tímovom
  priečinku. Server zmenu odmietal a nikdy neodišla
  (`tests/test_rc1_member_edits_admin_item.py`).
