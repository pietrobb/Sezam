# Step 5: tests, random model, documents, and the measure of the whole

Code read: worktree `wp/s12`, commit b896ea5. Reading, grep and small counting scripts only; no test, model or mutant was run. "Function" = a test function. SM = `tests/test_sync_state_machine.py`. Sizes of new code are estimates.

**The result in five lines**
1. Two parts of "step 5" come too late there: the test that counts notes and states, and the replay of the model against the real program. Both belong **before step 3** (package 5.1).
2. Tests leave **with the code they test**, in steps 3 and 4. 83 test files import a desktop module that goes; they break the moment it is deleted.
3. 233 test files (838 functions) test a mechanism that disappears. Only 110 of them (249 functions) can go without more thought. The other 123 (589) speak of a leak, a lie or a lost text and must be told again.
4. 212 files (1,193 functions) need a look, one by one. This is the real work and risk of step 5.
5. The program itself hardly gets shorter (section 6). What falls is notes, waiting states, exceptions and tests.

## 1. Tests today, by subject

937 files, 4,761 functions: `ls tests/test_*.py | wc -l`; `grep -rhoE '^\s*(async )?def test_\w+' tests scripts --include='test_*.py' | wc -l`.

| Subject | Files | Functions | of these tell again (files / functions) |
|---|---|---|---|
| Recovery without the admin (reseed, put back, send again, rejoin) | 84 | 405 | 50 / 303 |
| Forks, follow the server, forget the pin | 22 | 73 | 16 / 55 |
| Queued team changes | 28 | 80 | 11 / 40 |
| Journals of re-key and key change | 63 | 142 | 32 / 95 |
| Collected delete marks, 410 | 25 | 66 | 6 / 27 |
| Orphans and tree repair | 11 | 72 | 8 / 69 |
| **Mechanism goes** | **233** | **838** | **123 / 589** |
| **Need a look** (ordinary use, or a leak or lie, told through an old mechanism) | **212** | **1,193** | |
| **Stay** | **492** | **2,730** | |

**How sure is this?** I sorted by file name, first line of the description and word counts, not by reading each file. Of the 233 I read the beginnings of 24, drawn at random: all fit, and at least 4 were about a leak, a forgery or a lost text (for example `test_r13_removal_unnamed.py`). "Tell again" is a word search in the whole file (leak, forge, lying, removed member, is lost, silently, vanish and similar), so rather too wide. The lists are in `simple/work/step5/classes.py`. Not sorted: phone (159 files, 433 tests; 30 files name an old mechanism) and Rust (171 tests).

**Rule for every deleted test.** The package that deletes it adds a line: *old test, promise 1 to 4, new test* or *cannot happen any more, because ...*. The reviewer checks these lines, not only the code. Without a line the test stays.

## 2. The random model and its judge

The random model is SM (the name pattern in the task finds one unrelated file): 9,389 lines, 74 rules, 11 checks after every step, 94 test functions, most of them fixed stories. Two machines run at random: 6 and 8 examples on a push (:7866, :9069), 300 at night.

| Promise | Checks that carry it today | What happens to them |
|---|---|---|
| **1. No leak, no forgery** | `_check_members` :4772, `_check_member_reads` :4870, `track_member_keys` :2394, `no_key_for_made_up_accounts` :2371, `no_write_level_nobody_granted` :2380, `no_folder_a_made_up_account_wrote` :2221, `the_server_log_follows_the_rules` :6269, `an_envelope_goes_with_its_access` :6373, `ai_stays_off` :4502 | **Never weaker.** :6373 becomes stricter: its excuse "waits in a queue" goes. `every_device_holds_one_log` :6288 gets one new sentence: "or a higher start by the admin my log names" |
| **2. Nothing typed is lost** | `_check_nothing_lost` :4938, `no_device_loses_key_material` :4435, `_check_devices_unlock` :4912, `_check_saved_copy` :2554, `_check_served_blobs_have_served_keys` :4639 | **Never weaker.** The excuse for collected items goes. Each text is on the server, in a list or in a saved copy, and the list names it |
| **3. One start, one click each** | `_settle` :4560 with 6 rounds (:104), `_check_new_device_matches` :5023 | New: after a loss exactly one start and at most one "accept" per device, then all equal. The number of clicks is counted |
| **4. No loss, no trouble** | the same `_settle` | New: without a loss no device ever shows a trouble state |

**Excuses that go:** about 20 helpers that allow something "because it waits", from `_waiting_members` :467 to `_share_again_what_the_server_lost` :5955 (found with `grep -nE 'def _\w*(wait|lost|withholds|behind)\w*\('`: 26 lines, a few of them no excuses). **Rules that go:** `abandon_rekey` :1604, `gc_tombstones` :4182, `user_forgets_the_pin` :5762, `operator_loses_the_log` :5812, reseed, forged restore. `server_restore` :4229 becomes restore + start + accept.

**Saved cases:** 117 of the 133 programs in `tests/property_programs.json` use a rule that goes. The 76 lines of `property_seeds.txt` depend on the exact set of rules; expect none to survive. A program that found a leak or a loss becomes a fixed story; the rest go.

**Mutants** (`scripts/mutants.py`, 1,751): 312 change code that goes and 574 are only killed by tests that go, together **886 lose their subject**. 292 stay, 573 need a look. None of the 7 that block a push loses its subject. 80 change the judge itself: 72 of these guard excuses and go with them; 8 stay (LG7, KR16, FG1o, IQ4 to IQ8). Every new check of promise 1 and 2 needs its own mutant that makes it blind.

## 3. Tying the complete model to the real program

**Smallest useful form.** One test steps the model and the real desktop code plus the real server through the same story, in one process, and compares a small picture after each step: the state shown on each device; each text on server, device, unsent, saved copy; members and rights; who can open what.
- *Server:* use the double `tests/schema_double.py:82`, on which the real backup and restore already run. The one in SM (:138) has neither. At night the same stories on a real MariaDB.
- *Stories:* the shortest one for each of the 40 wrong rules the model has caught (19 planted mistakes, 21 other readings). They have 1 to 14 steps; 10 need no loss, 28 a loss, 2 a lying server. The replay uses the *right* rules; if they do not offer a step, the program must not offer it either.
- *Cuts:* each story again, once with each request lost and once with each reply lost. The model knows a change only as a whole; the cut is what the real program can get wrong.
- *Missing piece:* stories are stored as sentences. The labels inside the model (`model.py:1678`) must be written out too. There are 43 kinds of sentences, so about 40 actions to drive.

**It would catch:** a right that comes back in a start, a wrong tick, the state table in the wrong order, a removal stopped by a conflict, an old password that wins, a text that is in no list. **It would not catch:** two requests at the same moment, slow or huge teams, screens, page and phone, and all the model leaves out (keys of private folders, names and fingerprints, links, AI, parts of an upload, clocks, the upgrade). Page and phone get the five most important stories in 5.2 as scenarios in `tests/conformance/` (19 today), which run on all three.

**Where:** the frame in 5.1, before step 3. A list "not yet" names each story the program cannot do and the package that brings it; the list may only get shorter. Step 3 switches on its stories, 4.4 to 4.6 the ones with a loss. **4.6 may delete the old recovery only when the list is empty.** Time per story: not measured; measure it first.

## 4. The counter

It goes into `scripts/metrics_ratchet.py`, `docs/METRICS_RATCHET.json` and `tests/test_metrics_ratchet.py`. They run on every push and already fail when a number falls and nobody lowers the limit. **One change:** today a number may rise with a written exception (`metrics_ratchet.py:99-103`). These counters refuse exceptions; a rise needs the user.

| Counted | Today | Goal | Command (in the worktree) |
|---|---|---|---|
| Side notes with a `*_META` name | **72**, not 70 | 1 | `grep -rnE '^\s*_?[A-Z_0-9]*META(_KEY)?\s*(:[^=]+)?=\s*"' src/sezam --include=*.py \| wc -l` |
| All keys given to `get_meta`/`set_meta` (and `_json`) | **108**: these 72 and 36 without such a name | at most 37 | script over the syntax tree; becomes the test |
| Keys computed while running | 21 places | only down | the same script |
| Waiting states | **26** | 4 | distinct names in the 29 `PendingState(` calls of `src/sezam/vault/pending_states.py` |
| Kinds of rows that wait to be sent | 15 | only down | `sed -n 33,47p src/sezam/vault/outbox.py` |

The second line matters: a note without the ending `_META` escapes the first. Most of the 36 are lasting facts (login record, server address, AI switch); some are real notes (`foreign_dek_ids`, `joined_account_unpulled`, `org_recovery_stale`).

**A gap in the plan:** step4.md ends 43 notes and 9 waiting states. So about 29 notes and 13 waiting states must fall in step 3. I found no step3.md yet; it must name them.

## 5. Documents and CI

| Document (lines) | What describes old rules | When |
|---|---|---|
| `ZNAME_OBMEDZENIA.md` (4,206) | :38-351 after a server loss: goes. From :653 on, the history of repaired findings: goes, git keeps it. :352-652: look at each. :1-37 stays | :38-351 with 4.6, rest 5.3 |
| `TECHNICKA_DOKUMENTACIA.md` (2,898) | 7.7 collecting (:1241) and 16.6 reseed (:2498) go. 5.3 (:733), 7.2 to 7.4, 8.3 (:1345), 10.1 and 10.2 (:1635), 11.4 (:1861) are written anew. 16.7 (:2541) keeps the operator's part | with 3.x, 4.x |
| `DESIGN_TEAM_LOG.md` (865) | the restore and fork parts, from :204 to about :280 | with 4.6 |
| `ROOT_CAUSE_PLAN.md` (440) | section 4 with its eight checks (from :312): replaced by the four promises | 5.3 |
| `EMERGENCY_KIT.md` (67) | names `sezam server reseed` twice; `tests/test_ai_r4_emergency_kit.py:30` even demands it | **with 4.6**, or the test fails |
| Handbook (256) | :187-203 upgrade; :232-236 "offline: yes" must add "changes to the team need a connection". Nothing for the admin after a loss | 5.3 |

**The operator's page.** Copy the backups *and* the information file to another machine. Always use `restore`; never put an old disk image back without it. `new-start` prints a code, valid 24 hours, for the admin only. Sign-ins, invitations and public links end with it. An empty server prints a code too.

**The admin's page.** Use the desktop, not the browser. Nobody is ticked: read what stands beside each name ("removed on Tuesday", "reads", "writes"). Finish, then tell everybody to press "Start to accept" once. Who asks to be admitted afterwards; comparing fingerprints. Have a second device. Print the recovery shares again after a handover.

**What a team user sees at the upgrade.** First he synchronises every device until nothing waits. All programs are upgraded together; an old one says "update the app". Then one click, "Start to accept", and perhaps a list of what this device has differently; the old state is saved in a file. From then on, team and password changes need a connection.

**CI** (`.github/workflows/tests.yml`). *Still blocks:* commits, both Python halves with `mutants.py --push` (:157), host, docker, core, mobile, mutants-pr. *New and blocking:* the replay; the model's small worlds (40 complete worlds of at most 20 seconds each, together 213 seconds in `results/worlds.json`). The whole model (105 minutes of computing) at night and when the model or SPEC changes. *Shorter:* both Python halves, mobile, core; the nightly stateful-deep, stateful-phone and mutants, which only inform (:232, :276, :321). By how much I cannot say; I have no times per file. The halves become uneven (of the `r13` files 476 of 950 functions go, of the others 362 of 3,811): split them by measured time. The replay and one story per promise belong into `tests/acceptance.py:37`, where a skipped test fails.

## 6. The measure of the whole

One table in the repository, filled in before step 3 and after each package:

| | Today | Goal |
|---|---|---|
| Side notes / waiting states | 72 / 26 | 1 / 4 |
| Exceptions in "download again" | not counted | 0 besides those of SPEC 11 |
| Clicks after a loss, for each other device | not limited | 1, checked by the replay |
| Stories of the model the program passes | 0 | 40 of 40 |
| Excuses in the judge | about 20 | 0 |
| Mutants without a subject | 886 | 0 |
| Program lines (desktop 58,312, server 13,252, page 16,294, phone 27,328, core 10,408) | **125,594** | about 3,000 fewer by step 4 |
| Test lines (Python 166,242, phone 22,231) | 188,473 | the 233 files have 33,694; the 212 have 52,839 |
| Document lines (`docs/*.md`) | 10,910 | under 6,000 (my aim, not a measurement) |

(`git ls-files 'src/*.py' | xargs cat | wc -l` and so on.) The 3,000 come from step4.md: about 7,800 lines go, about 4,800 new ones are estimated. Step 3 is not in it. **Tell the user this before he expects a small program.**

## 7. The packages

**5.1 Guard rails. Before step 3.** The counters without exceptions; the model in the repository (`tests/model/`, 3,054 lines, unchanged) with labels written out; the replay with the stories today's program can already do; the CI job; the table of section 6. *First failing tests:* a new `X_META` turns the counter red, also under a name without the ending; a planted mistake ("an own earlier edit is a conflict") turns the replay red. It deletes nothing. About 900 new lines, most of them the driver. Risk: small. If the driver grows far beyond that, stop and keep only the ten stories without a loss.

**5.2 Tests and judge. After 4.7.** SM cut down to ordinary use, lies and one restore with a start; excuses out; the four promises as its judge; saved cases, seeds and mutants sorted; what is left of the 212 files decided one by one, each with its line. Split by subject if a review fails twice; the judge comes first and alone. *First failing test:* for each check of promise 1 and 2, a mutant that makes it blind. Risk: **high**, since a deleted test is not missed until the leak comes back. *What must already be done:* steps 3 and 4 removed the tests of their own code.

**5.3 Documents and CI. Last.** The two pages, the upgrade text, the old chapters out, halves split by time, the final numbers. *Test:* every command named in the pages exists, as for the emergency kit today. Risk: small.

**Answers that would change this**
- **Q1** no: the 11 files on tree repair stay, with their modules. **Q13** no: another upgrade text and one test series per conversion.
- **Q2, Q3, Q18:** other expected ticks in the replay and on the admin's page. **Q15:** what a device with a known removal may still send.
- **Q7, Q8** no: one more waiting state each, so the goal is not 4. **Q12** yes or no: whether promise 2 holds for the browser.
- **Q4, Q9, Q10, Q11, Q14:** the two pages, and the stories about passwords, a lost admin and a long removal. **Q5, Q6, Q17:** texts, and what the saved copy contains. **Q16:** one known exception to promise 2 with a lying server; the judge must name it, not hide it.

**Not checked:** most test files beyond their first lines; phone and Rust tests; running times; whether the nightly mutants finish in their 180 minutes. Of the documents I opened only `ZNAME` :1-108, the technical chapters 7.7, 8.3 (part), 16.6 and 16.7, the kit and the upgrade part of the handbook; the rest by headings and word search. Waiting states of page and phone: the counter does not see them.
