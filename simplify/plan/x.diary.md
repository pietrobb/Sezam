# L1, first commit: the diary goes

Commit `bea0fa5` on 50f5213, in the worktree `/tmp/claude-0/s/307991339862/scratchpad/wp/l1d` (detached, not pushed).
Five files, 223 lines more, 3,634 fewer. `docs/ZNAME_OBMEDZENIA.md` has 814 lines instead of 4,256; all `docs/*.md` together 7,561 instead of 10,973. No line of the program changes.

Words used below. *Re-key*: a folder gets a new key after a member is removed. *Full resync*: a device takes everything from the server again. *Reseed*: one device fills an empty server again. *Log*: the signed list of team changes.

## 1. What was cut

Lines 629 to the end (3,628 lines), not 653: line 653 is in the middle of a paragraph, and 629 to 652 tell only of faults that are fixed. Before deleting I counted: 30 sections; 28 name their tests; all 113 test files and 26 pinned programs named there exist in the tree. The other two sections are the ones saved below.

## 2. What was saved, and where

| What | From (old lines) | To |
|---|---|---|
| Which finding blocks a release ("Triedenie nálezov pre vydanie") | 4026-4057 | `docs/TECHNICKA_DOKUMENTACIA.md`, new Appendix D, with an entry in the contents |
| Four small things of review 11 | 3139-3157 | the same appendix |
| What is still open | all over the diary | `docs/ZNAME_OBMEDZENIA.md`, new last section "Známe otvorené", 70 points |

The two saved sections were reworded so that they stand alone: they pointed to "above", "the next part" and to names of old rounds. The way back after a forged move is written out now.

The start of the document says what belongs in the list: what stays open, in one sentence. How a fault was found belongs in the commit message and its test.

`docs/SIMPLIFICATION.md`: the count of document lines is 7,561 now (goal: under 6,000).

## 3. What is open today

The list has three parts: ordinary use, after a loss of the server's data, and a server that lies. These matter most, measured by "locked out" and "typed text lost":

1. **After a loss, a desktop can refuse the server's log and has no way out** (old lines 3529-3536). The server loses its log, the desktop makes its grant again, then the server is restored from a backup that has the first grant. The desktop answers "one this device withdrew" (`core/src/teamlog/fork.rs:92`) and stays refused. Rare; only after two losses.
2. **An edit a removed member saves in the second of the removal is replaced by the older text** (3818, 4187). In the worst case it is in no history.
3. **A raised right is dropped without a word by `sezam abandon-rekey`** (3504). Afterwards a device of the member can lack the folder until the right is lowered and raised again.
4. **A removal is final once it waits to be sent** (3459).
5. **A removed former admin whose desktop died before the re-key**: folders whose keys no other admin device has open only for another member (3463).
6. **A member's item the reseeding device had not pulled** stays on that member's desktop or in the saved file (692-712).

How sure this is. For about a third of the points (e) I looked at the code of 50f5213 and the limit is still there. The rest is taken from the diary as it stood; I did not try any of them in the running program. No point was found closed and left in the list.

Checked in the code of 50f5213, among others:

- The page ends "Retry" at the first refusal that is neither a conflict nor one of the team log: `retryAllWebDirtyObjects`, `web/static/js/app.js:6888` (the line that throws is 6985).
- The page deletes the kept keys when the old password is declined: `offerWebKeysOfOldKek`, `app.js:7991`. Unsent changes set aside stay.
- An item shared for editing in a subfolder is read-only on the page: `folderAccessLevelForObject`, `app.js:5887`, looks only at the direct parent folder. The phone uses the same rule (`mobile/lib/models/vault_models.dart:112`).
- The phone sends first and pulls afterwards: `_syncOnce`, `mobile/lib/services/sync_service.dart:3826`.
- A session ended after the backup works again: `issued_before_account`, `server/app/dependencies.py:140`, compares only with the time the account was made.
- `own_root_queued` still leaves one unsent change of a member: `src/sezam/vault/sync_resync.py:738`.

**Not in the list, because the diary never said it:** in 50f5213 one own folder key that opens nowhere still shuts the whole vault. Package 3.1b (tree p31s, commit 91f222e) closes it and is not joined yet.

## 4. What was dropped, in groups

| Group | Examples (old lines) |
|---|---|
| Told as fixed; the commit and the test hold it | most of the text |
| Closed by 4.1 part 1 | a name or item at the last possible number 2147483647 (3738, 3815, 4198): 768803f. Deletes the server cleared away (3928-3948): 50f5213 |
| Closed by a later package of R13 | the web key store (1029, 1090), the phone's key store (1086), a removed member who holds a live key (1262-1283), "keep mine" on the page (1731), the phone after losing the right to write (2848), the phone's unsent delete (4182), a re-key a dead desktop left (3331) |
| Closed, seen in code and test names only | R1, R2, R3 of the forged move (2992, 3018): `take_newer_contents` in `src/sezam/vault/misplaced.py:311`, `tests/test_r13_edit_vs_move.py`, `tests/test_r13_r2_launder.py` |
| Only a trial version could meet it | old vaults and old notes of programs before the first release (790, 1110, 1565, 1858-1875, 2751, 2777-2789, 2829, 3982) |
| Only the random test, its judge or the build | 723-750, 1015-1054, 1101, 1168, 1376, 1737-1742, 2101, 2864-2937, 3120 |
| Notes on the inside with no effect for a user | 1096-1100, 1756-1779, 1989-2028, 2068-2078, 2243-2252, 3084-3119, 3208, 4211 |
| Already told in the part that stays | recovery shares (1577) |

## 5. Who reads the file

**No check asks for an entry in the diary for each fix.** Not `scripts/commit_discipline.py`, not the CI, not a test. Only the start of the document itself asked for it, and it became a habit: 75 of the last 122 commits wrote in it. What replaces it: the commit message (its red line and its reason are checked already), the test, and one sentence in the list only when something stays open. A new check is not needed.

| Reader | What it needs | Done |
|---|---|---|
| `tests/test_tooling.py:110` | the file exists; its docstring said failures are listed there | wording; the check is as before |
| `tests/test_tooling.py:120` | the table "Bežné scenáre" | stays, unchanged |
| `.github/workflows/tests.yml:269` | a comment, the same words | wording |
| `src/sezam/vault/reseal_plan.py:23` | the open point of review C12 | a sentence in the list; the program is not touched |
| `server/app/restore.py:45` | "Obnova servera po strate dát" | stays |
| comments in 10 other test files and `tests/property_programs.json` that name a limit | the limit | each is a point in the list or in the part that stays; no test changed |
| `docs/TECHNICKA_DOKUMENTACIA.md` (5 places), `docs/SYNC_SINGLE_SOURCE.md:332` | parts that stay, or the point about old sessions | nothing to do |
| `docs/index.html`, README, CONTRIBUTING, `scripts/*` | do not name the file | nothing to do |

## 6. Tests run

- 638 passed, 6 skipped: ten test files that read documents.
- 80 passed: the commit check, the ratchets, the mutant harness.
- 1 passed: the one test of `tests/test_ai_s2c_agent_approval.py` that reads a document.
- `commit_discipline.py range 50f5213 HEAD`, the public-repository check for this commit, and ruff: clean. The public-repository check ran without the private list of the maintainer (it is not on this machine), so only its built-in rules were asked.
- Not run: the full suite.

## 7. For whoever joins the open packages

Each of the four trees changes the deleted part, so `docs/ZNAME_OBMEDZENIA.md` collides with each of them (tried with `git merge-tree`; for p32 it did before this commit too). Take the deletion, and carry over by hand:

- **p31s (3.1b):** its new section at the end has five limits. Put them into "Pri bežnom používaní", one sentence each.
- **p32:** its two new sections stand in the part that stays. Its changes below old line 629 fall away, except one point: two tabs of the page and the same key record (low risk).
- **p32ph:** its section "Neodoslané úpravy na telefóne" replaced a diary section. Move its five points next to the desktop's.
- **p32pg:** its paragraph "Od balíka 3.2" (old line 1766) describes how the page works; that belongs in the technical document. One limit from it is worth a sentence: text typed in a private folder that was shared meanwhile goes to the new readers.

Points of the list that fall later. All (e), to be checked when the package is joined:

| Package | Points |
|---|---|
| 3.2 | the needless question after a re-key; "keep mine" that does not save the server's text; an unsent change going out under an old key |
| 3.3 | a waiting removal; the raised right; the dead desktop before the re-key; the edit in the second of the removal |
| 4.2 | an item under another folder's key; the page or phone writing while a folder is moved; C12 |
| X and 4.3 to 4.6 | the whole part "Po strate dát na serveri"; forget-pin; what a full resync holds back |

## 8. Proposal

Lines 424 to 630 of the file as it is now ("Súbežná rotácia identity…" and "Známe otvorené po R12") are the same kind of diary, about 200 lines. The plan does not name them, so I left them. They can go the same way; `tests/test_r12_known_open.py` and `tests/test_sync_state_machine.py:5239` point there and need new words first.
