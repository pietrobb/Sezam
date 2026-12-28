# Sezam: the simplified rules (specification, second version, corrected after check.md and, on 28 December 2026, after the third model and plan/PACKAGES.md section 5)

> **Clean start (the user, 28 December, evening).** Sezam is installed nowhere and nobody uses it. No vault, database, log, backup or program from before the first release has to be read, converted or answered. Everything in this text that exists only for them falls away; `plan/clean-start.md` says what, package by package. Not "old" in this sense: a backup or a device of last week made by the same program, a device offline for months, a program one release behind after the first release.

27 December 2026. Basis: PLAN.md (approved; it wins over this text). This version closes the 8 fatal points of the two attacks and the 18 places where the first model found the text wrong, unclear or silent; ANSWERS.md has one line for each. The model (`model/`, results in MODEL.md) follows this text rule by rule. Code read: `wp/int10-f`; no code of Sezam was changed or run. **[Q..]** marks a point that was put to the user (section 9). **On 27 December 2026 the user approved all of them as recommended** (7 grouped points; the smaller ones left to us).

## 0. Words and the eight ground rules

- **Team log**: the list of signed records saying who is in the team, who is the admin, and who may read or write which shared folder. Each record names the one before it. Only the admin adds to it (except a change of a person's own keys).
- **Folder key**: the secret key of one shared folder. **Envelope**: that key sealed for one person.
- **Row**: a folder or an item, sealed, signed by whoever wrote it, with a number. **Delete mark**: a row saying "deleted".
- **Login record**: a person's private keys sealed with his password, **every folder key of his own that the server has, sealed with the same password** (for an admin also those of shared folders), what the server needs to check the password, and the hash of the log's first record, so that a new device knows which log is the right one. These parts are one piece: whoever stores it, sends it, puts it into the information file or a start, or gives it back, does so with all of them. (The key of a private folder made later goes out with that folder's row and belongs to the piece from then on. A new private folder does not change the number of the login record. Of two records with the same number and password, the one with more folder keys is the newer one: the server, the information file and every device take it, and a device that has more keys than the server gives them back by itself. A row in a new private folder is taken only on top of the login record this device has; if the server has none or another one, the record goes first.)
- **Commit**: one accepted change that carries rows. (A change without rows shows in the log's end or in the login record.) It gets the next place in a list and a random **token**. A restored server repeats places, but not tokens.
- **Start**: the record by which the admin, after the server lost data, says what the team is now.
- **Area**: one shared folder with everything in it, or all private items of one person.
- **Log end**: a device's copy of the log up to the last record it knows.

**How requests work**
- **G1. One request, all or nothing.** Each change is one transaction and one commit. If it is refused, neither side stores anything about it.
- **G2. A device learns only by pulling.** A reply to a request means only "now pull". An edit stops being unsent, and a record enters the device's log, only when a pull brings it. So a lost reply needs no rule.

**What is valid**
- **G3. Right, key and writer agree.** For each shared folder: everyone the log lets in has one envelope of the current key, nobody else has one, and whoever signed a row may write there. The server refuses a change that breaks this; a device judges every row it takes by the log it holds.
- **G4. A row that does not open, or whose writer may not write there, is named and left as it is.** It is not taken over, it is not deleted, and it stops nothing: no removal, no start, no password change. An edit on such a row is an ordinary conflict, also when only the writer had no right: "The server's version does not open. Keep yours?" The server's copy that was not taken is held beside my own, in the same table as the other side of a conflict, and judged again at each pull; if the fault is shown to be in that copy, the person can send his own again.
- **G5. Own knowledge gives, foreign knowledge only holds back.** In a start, people, keys and rights come only from this device's own log. What any other source says (a log somebody handed in, the server's log, the information file) can only keep a person, a key or a right *out*. One thing more may come from outside: a signed handover proves who the admin is.

**What is newer, and where it belongs**
- **G6. Newer means a higher number.** Every row, login record and start carries a number: the server's time in seconds when it is sent, or one more than the last number known for that thing, if that is larger. The server takes no number above 2,000,000,000, except one more than the last number it has for that thing. No check looks at the clock, so a clock that was wrong for an hour blocks nobody. A row that is only sealed again gets one more than the number it had, never the time. It keeps its number when it is put into a start as it is, or sent back from a list. The highest time that is ever used is 1,900,000,000, so that later changes still fit below the limit. A delete mark is sealed again at its own number. An unsent edit counts as just above the text it was made from.
- **G7. The key says where a text belongs, never the folder tree.** A row stays in its area for ever, and an edit goes out only under the key of the area it was typed in. Moving something into another area makes a new row there and a delete mark here, in one request (a large folder in several, each with whole pairs). The mark says inside its sealed text where the item went; the new row does not say where it came from. The item keeps its creator, or gets the mover if the old one may not write in the new area. If the item was deleted or moved elsewhere meanwhile and nothing was typed in it, the move ends by itself; if something was typed, one question. All shared folders stand side by side at the top, each with its name sealed under its own key **[Q1]**. If a row names a folder that is missing, deleted or of another area, it is simply shown at the top of its own area.
- **G8. One log for ever.** A start is a record in the same log, not a new log. So everybody keeps knowing who was removed, which keys were replaced and which rights people had. Only a log with another first record is another team.

**New-key block.** A new folder key always goes out in the same form: the log record; an envelope for each allowed person; the old key sealed under the new one; every row of the folder, sealed and signed again by the admin. It is made from the rows *as the device last pulled them*, so unsent edits and open conflicts play no part. If one of these rows changed meanwhile, the server refuses, and after a pull the second try seals only what changed.

## 1. What is stored

### Server

| Stored | Reason |
|---|---|
| Accounts: id, name, public keys (now and replaced, with certificates) | sign-in; checking older signatures |
| Login record per account | sign-in on a new device |
| Rows with creator and write policy ("only the creator may edit") | the content |
| Team log | the only source of membership, rights, admin and printed recovery shares |
| Envelopes; old folder keys sealed under newer ones | reading |
| Commit list (token) | noticing a loss |
| Random id of this server | everything that gives access without the log carries it (section 3) |
| Invitations, device codes, sign-in challenges, limits, public links, AI switch, audit | as today |
| "Waiting for a start": hash of the operator's code | section 3 |
| Log ends handed in; parts of a large change | G5; section 5 |
| Ids of items collected before the upgrade | never grows again (section 6) |

*Goes, compared with the first version:* the lowest start number, and the start number under which a password last changed. *Goes, compared with today:* the second copy of the log, the clocks for collecting delete marks, the tables of write rights, admin and active flags, the copy of the recovery wrap, and the checks of the folder tree ("parent deleted", "folder cycle").

*Outside the database, beside the backups:* the **information file**. After each team, key or password change and each new private folder it gets the signed records and the newest login record of the account. Signed records are never removed; of the login records it keeps the newest of each account, the newest for each pair of personal keys, and those of 30 days (the time the database keeps them). Old ones are thinned out only from the upgrade on (4.7). It is no more secret than the backups it lies beside (they hold the same login records), so it needs the same care **[Q4]**.

### Device (desktop, phone, page)

| Stored | Reason |
|---|---|
| Rows as the last pull gave them (today not on the page **[Q12]**) | offline reading; base of every request |
| Unsent edits, sealed with the key they were typed under (this device keeps every key it ever opened, so no later key can strand them), each with the version and content it was made from | they get the folder's current key only when sent |
| Log up to its end | rights; names; noticing a loss |
| Own key pairs including all old ones, own folder keys, every key once opened | never deleted |
| Login record | offline unlock; giving it back |
| Last commit seen (token) | noticing a loss |
| Page only: hash of the whole state at that commit | while it keeps no rows |
| Names of the saved old copies not looked through yet | **the only side note** (72 today) |
| Older versions of items; settings, confirmed fingerprints, limits for AI programs, local audit | only on this device, as today |

### Device states, each with its one way out

They are computed at each contact, never stored. The first line that fits counts.

| State | When | Way out |
|---|---|---|
| New | no login record here | sign in, or open an invitation |
| Other password on the server | the server's login record is newer and has another password. (Asked once more just before "In step": mine is newer, but the server knows another password) | type the password the server has. Then the newer record wins, whichever side has it |
| Server lost data | the server says it is waiting; or, *if it has no newer start than mine:* its log does not continue mine, or it does not know my last commit, or it shows a row with a lower number than mine | the admin makes a start |
| Start to accept | the server's log has a newer start than mine and names me | accept (section 3), then "download again" |
| Not in the team | the server's log does not name me, or not with a key I have | "Ask to be admitted" |
| In step | all else. If my login record is newer and has the same password, the device gives it back by itself (opened by fingerprint or in a running session, it asks for the password once) | (none needed) |

After a start nobody's last commit is known; that is why a newer start is looked at first. "There is an old copy to look through" is a badge on *In step*; it blocks nothing. In every state reading and editing go on; only *In step* sends. While the server waits, a device may still pull, if the server's log continues its own and knows its last commit.

One **edit** can be unsent, in conflict (keep mine or theirs) or without a place (the right or the folder is gone: keep it in my private folder "Recovered", or discard). An edit made on one's own sent but not yet confirmed edit is no conflict. A **row** can fail to open. Nothing else waits (26 kinds today).

## 2. Messages

**Every request that changes something** names the log's last record it knows. The server refuses it if it is waiting for a start, if a team change does not build on the last record, if the signer may not do it, or if G3 fails. If something merely moved on, the device pulls and builds it again (three tries). The user sees "Done" (also when somebody else did the same meanwhile), "Not done: *reason*. Nothing was changed." or, with no reply, "Not confirmed, checking" until the next pull shows which. Offline: "You are offline. Nothing was changed; Carol still has access."

| Message | In the one request | Server also checks | Other devices, after a pull |
|---|---|---|---|
| **Item edit** (also delete, move, several rows at once) | rows sealed now with the current key of their area; number and hash of the version each was made from | that version is still current; key is current; signer may write here (for a move, in both areas); "only creator" policy. Such a refusal counts as "no right to write" | take the row. An unsent edit of the same row moves onto it if the *opened content* it was made from is unchanged; else conflict |
| **Invite** | an invitation; the link carries the log's first-record hash | sender is admin | nothing |
| **Ask to be admitted** | name, public keys, login record; from an invitation or an existing account | invitation valid; or an account named by this log or a handed-in one, proved with its key | admin sees "Bob asks to be admitted" |
| **Admit** | `member.add` with the keys and the **name [Q5]**; rights with envelopes. The screen shows the fingerprint to compare, and the rights Bob had before, *not* ticked | keys are those Bob sent; a replaced key is never admitted again | Bob: in step |
| **Remove** | `member.remove`, new-key block for each folder she could open | every row of those folders is there or named (G4) | Carol's sign-ins end; others take the new key |
| **Share, or raise a right** | right and envelope. For a private folder: a new shared folder with a new id and a new key, and everything in it (also subfolders with a key of their own) as new rows there with delete marks in the private one; the question names the number of folders and items; one request, so about 120 MB at most | G3; creators stay | rows appear |
| **Lower or take away a right; new folder key** | the right, new-key block | as Remove | the same |
| **Hand over the role** | both role records; for the new admin every folder key he lacks; for the old admin a visible "write" right on each shared folder **[Q7]** | exactly one admin after it; the new one has a login record on the server | the new admin is asked to print recovery shares; his first sync seals every envelope again in his own name (no new folder key), so that nobody hangs on the keys of the former admin |
| **New keys for a person** | `member.keys` signed by old and new key; login record; own folder keys sealed again; envelopes of the shared folders he can open, sealed *by himself* to his new key **[Q8]** | proof of the current password; every own key on the server is there or named (G4); he holds those rights; the envelopes go only to him | his other devices take it by themselves: it opens with the same password (a device opened by fingerprint or in a running session asks for it once). Whoever handed the role over waits with new keys until the new admin's device has synced once |
| **Password change** | login record; own folder keys sealed again; an admin with printed shares is told at once to print them again, as today (also at "New keys") | proof of the current password; every own key on the server is there or named (G4) | his other devices: "Other password on the server" |
| **Printed recovery shares** | record and wrap in the log | sender is admin | nothing |
| **New start** | section 3 | operator's code; section 3 | "Start to accept" |

**Whoever loses a right loses it at once** *(approved by the user on 28 December)*. Normally the right and the new folder keys are one request. If that cannot be (somebody changes something in every pause, a folder is too large for one request, its key does not open on this device), the record goes alone; the folder can be read, but nobody can edit in it until the admin's next sync gives it its key. Nothing is stored for this; the log shows it.

**One rule for login records.** A record is known by its salt. The server replaces one only by a newer one (G6), and only with proof: the password it knows, or the printed shares; if it has none, the account's key is enough. **It takes a login record only if it contains the key of every private folder that the server's own record has.** The device opens that one, with the password in use or the one just typed, and takes the keys along. A newer record of the server that opens with the password in use is taken by the device itself, in every state and before anything else. The information file and a start obey the same rule, so an older password never comes back by itself. **When the server takes a login record, an open request of that person ends:** the request was made on the record before. His device then says again where it stands; usually it only needs the password the server has now.

**Printed shares are another way to sign in.** They open the admin's login record *on the device*, also while the server waits. He types a new password. It goes out as an ordinary password change, or with the start.

No journal is needed: if the device crashes after sending, the new keys are in the login record on the server and open with the password just typed.

**Which program can do what.** The desktop does everything. The page edits items, invites, admits, removes and uses printed shares; it cannot share or hand over. The phone edits items and makes no team change. Every program can accept a start and download again. A start is made only on the desktop. The full table is in plan/step3.md, section 3. Page and phone get a small screen to change one's own password (package 3.1).

**Download again** (any device; also from Settings, there only if the server's log continues mine, and also in "Server lost data"; one question, no password):
1. Download everything into a new vault beside the old one. If it is cut, it goes on where it stopped.
2. Switch over in one local step. In the same step the old vault, with everything typed until now, becomes an encrypted file (the saved copy).
3. **What comes from the server replaces what came from the server, without exceptions. What exists only on this device stays:** keys, login record, settings, confirmed fingerprints, older versions of items **[Q6]**. Rows are checked as always (G3): "no exceptions" is about what is taken, not about what is checked.
4. **The list** shows every row where my copy, or my unsent edit, differs from the server's in text, name, folder or "deleted". One kind is left out: if the server knows my last commit and has the higher number, it is only news. A row is **newer here** if the server lacks it or has it with a lower number, or with the same number but not opening. Own private rows that are newer here are ticked in advance; "Tick all" ticks everything newer here; the rest one by one **[Q2]**. The list is computed again after each pull. The page lists what it holds: its unsent edits and the rows of its last visit. A delete mark that belongs to a move is never ticked in advance, and "Tick all" takes it only together with the item's new place (else the item would be gone everywhere). The other side of an open question is listed too, and never ticked in advance. A copy whose number is later than the server's time now is never ticked in advance over another one; both are shown (the server's answer says its time). Items collected before the upgrade count as deleted on the server.
5. Ticked rows become ordinary edits on the server's current version. A returned row keeps its id and its creator. Who ticks an older text over a newer one makes a new edit with a new number. If the folder is gone, the item stands at the top of its area (G7); if I may not write there any more, it goes to my private folder "Recovered", hidden from AI.

All saved copies not looked through stay in the list, also after a second loss. Only the person deletes a saved copy. It opens with the living vault's keys; printed shares open none. It also holds the own audit records that were never sent.

**Sign-in on a new device:** name and password; the login record comes, then the log is taken if its first record is the one named inside, else the admin's fingerprint is compared as on the first day. Then "download again" with nothing to save.

## 3. When the server has lost data

**The server is waiting** in exactly these cases. Sign-in and reading work (they show nobody more than he could read at the time of the backup); it takes nothing but log ends and the start.

- The operator ran `restore` or `new-start`. Both first set the present database aside and print a long random code (valid 24 hours; a new one can be made; it may be typed again until a start spends it, and wrong tries are not counted).
- The database is empty. The code is printed on the console **[Q9]**. If the information file is there, the server takes the log and the login records from it.
- It is shown, by a device or by the information file when it starts up, a log that continues its own with a record the admin signed, or a start with a higher number signed by the person who is admin at the end of its own log. A log with another first record, a wrong signature or a number the server would not take (G6) does not count, so nobody else can stop the server this way.

At each `restore` and at each start-up the server takes from the information file every login record newer than its own.

**Everything that gives access without the log ends with a start:** sign-ins, invitations, device codes, public links. They are shut while the server waits and deleted in the start's transaction, so a cancelled wait brings them back. AI access is switched off by each device when it downloads again, because only the owner's signature can do it **[Q10]**.

**A device in "Server lost data"** hands in its log end and stops sending. If only items are missing it cannot prove that to the server; it tells its user to ask the admin, who gets a code by `new-start`.

**The start, on one chosen device of the admin.** The operator's code is the permission to make it; the signature decides who follows it. The device warns if it knows less than others ("better make it on Anna's laptop"), but it does not refuse. If nothing was lost, the operator can cancel `new-start` until a start is made. A `restore` started by mistake he can take back in the same way: the database of before returns, if it was whole and nothing had been lost before it. After a real loss he cannot.

1. The code opens it. The device hands in its own log end first. If the server has a newer password of his, he types that one first. Another device's half-made start is thrown away; without the code only the log's admin can open a large change.
2. *Which log it continues.* The longest one known that names him as the admin with a key he has; his own before any other. (Anna handed him the role and the database was lost before his device knew: the signed handover in the information file is enough.)
3. *People.* All names from every known log, **nobody ticked**. (If nothing was lost, as at the upgrade, there is a button "Tick everybody in the team today"; after a real loss there is none. Always the line "1 person is not ticked: Boris". Approved by the user on 28 December.) Beside each: the name the admin signed, **each folder with "reads" or "writes" that the tick gives**, "last synced", and what other logs say ("removed on 12 December", "keys changed", "right to Finance taken away"). A tick gives what this device's own log says, and never more than any other known log says (G5). A log that is only the beginning of another is ignored. Who cannot be ticked is admitted afterwards like anyone else.
4. *Items.* In shared folders, of the copy on the server and the copy on this device, **the newest valid one is ticked in advance**: it opens, and its writer may write there by the log now being signed. The copy this device already holds counts as valid, because the device checked its writer when it took it; so an item last saved by somebody the admin does not tick stays. The other one is shown with date and writer, and goes in only if he ticks it **[Q3]**. "Deleted" and "moved out" are versions like any other. Unsent edits are not part of it; they come in his own list afterwards, as on every device. A shared folder known only from another log goes in too, with the admin alone in it.
5. *Sign and send.* The request names the last information shown; if news about a *ticked* person has arrived, it is refused and the screen shows it. Each signature gets a new number. If the server refuses, the text is "The server says: not done".
6. In that one transaction the code is spent, all shared rows are replaced, and every named person who is not ticked gets a blocked account, so that he can ask to be admitted.

The start contains: in front of it, records that say what other logs know and this one lacks (people removed, rights taken away, folder keys); the start record (number, how many records belong to it, the admin's name), one record per ticked person and right, a new-key block for each shared folder, the recovery record, if the server's sealed blob belongs to it (else the screen says "print them again"; in a log with a start a recovery key counts only together with its blob), and the admin's login record if it is the newest. The admin becomes the signer of every shared row, as after each removal today; **who created an item, and so who may edit it, stays.** Private rows are untouched.

**Accepting a start.** One click, if one of these holds: the server's log continues mine; or the start is signed by the admin my log names, by somebody to whom he handed the role in signed records the log brings along, or by myself. Otherwise the screen names **my** admin, not the new one: "Your admin is Anna. This start is by Mallory. Only Anna can tell you whether that is right." Anna reads out the fingerprint; the user types it. If Anna cannot be asked, it is another team for this device: it joins by invitation, and its old vault becomes a saved copy **[Q11]**. Then R8 (section 6), then "download again".

| Case | How it is noticed | How it ends |
|---|---|---|
| Restore by the command | server says so | one start, then one click per device |
| Disk image put back without the command | server at start-up from the information file; else the first device with a newer log end; else a device whose last commit is unknown | `new-start`, then the same. *Until then the server runs on the old team list:* a removed person can read what is written and write, and a former admin is admin. The manual says: always use the command |
| Empty database | the server itself | the same; shared rows are those of the admin's device, private ones come from each person's own list |
| Second restore after a start | as the first | new code, higher number |
| Two admin devices at once | the second opening throws out the first | the loser sees "Start to accept" |
| Start on a device that was behind | information beside each name; later R8 | people held back are admitted afterwards |
| Start by a former admin who did not know, or by a member who got the code | his start continues no handover to him: the others are sent to *their* admin | the real admin makes a start, or is handed the role again |
| The only admin has no device and no login record left | nobody can start in his name | another member starts with the code; everybody asks the old admin, or joins by invitation **[Q11]** |
| Password changed after the backup | the information file has the newer login record, with the keys of his private folders | nothing to do. If the file is lost too: the person's first device gives the record back |
| Personal keys changed after the backup | the information file has the newer keys; the admin's device may know only the old ones | if it does, he cannot be ticked (G5): **he asks to be admitted, one step more for him and one for the admin** |
| Somebody joined later than the admin's device or the running log knows; or the admin did not tick him; or he has neither a device nor a login record any more | he is not in the start | the first two ask once to be admitted, the third comes by an invitation. In one rare order (his other device brings a newer login record while his request is open) somebody asks twice |
| Member with only the page | a browser used before still has his login record | he types the password. What he typed since the backup and no other device pulled is lost **[Q12]** |

## 4. Formats and existing vaults

**Stay:** all sealed and signed formats and the core's checks on who may write or hold a key, except that the folder above no longer counts (G7); whole numbers up to 2,147,483,647 for a row (seconds counted from 1 January 2026 fit until 2094, and existing small numbers stay valid). **Added,** as log rules version 3: the record `start`; the field `name` in `member.add` (coded, because the log allows only plain Latin characters). **Core rule added** if [Q8] is approved: an envelope a person seals to himself is valid for a key he may hold.

**Passing over [Q13].** All programs of a team are upgraded together; the server tells older ones: update the app. Each device synchronises first. Then the admin makes the first start, with nothing lost, and every device accepts it with one click. That one step brings the names into the log, puts all shared folders at the top and seals their names with their own keys, so no other conversion is needed. **No name is signed before this first start:** the screen takes the names this device already had, marks the people whose fingerprint the admin has confirmed before, and asks him to compare the others once. The server adds its new columns in a numbered step. A one-person vault without a log gets one at the first contact. Each device first keeps an exact copy of its old vault, which is never thinned out. What an old version had not sent is shown: edits in the list, team changes beside the name. A device that was away longer than the old 90 days comes in by the same click. A vault of the public release is made again and imported, as its handbook says today. **Way back, tested before any release:** old server program, backup from before, and the copy on each device give everybody the evening before. **[C, open]** whether the screen may offer "Tick everybody in the team today" when nothing was lost; the line "1 person is not ticked: Boris" is there in any case.

## 5. Large teams

Three calls serve large removals, starts, own new keys and password changes: **open** (code or the log's admin), **parts** (at most 1,000 rows or 8 MB; signature and shape are checked on arrival), **finish** (number of parts; every row and record in it is signed). Finish is one transaction that checks numbers, keys and completeness and moves the rows inside the database, so the server never holds them all in memory. The limit stays at 256 MB (20,000 shared items are about 60 to 120 MB); what does not fit is named, stays readable, and gets its key with the admin's next sync.

Cut before finish: nothing has changed, the server still waits, the same device sends only the missing parts; a new opening or 24 hours delete them. If the program was closed meanwhile, the change begins again: its new keys are stored nowhere, so there is no second side note. Crash during finish: rolled back. Lost reply: the pull shows the start. Nobody else ever sees parts. A removal that needs parts sends its record alone first, so the person is out before the first part is uploaded **[Q14]**.

## 6. R7 and R8

**R7, delete marks are never collected: for.** Then "the server does not have it" has one meaning; the 90-day state, the "too old" answer, the collecting clock and every rule excusing a missing row disappear. Little space is lost: the server already keeps a line for each collected item for ever. My estimate: 100 people deleting one item a day each make about 100 MB a year.

**R8, a device that knows of a removal the start lacks: for, in a simpler form [Q15].** It is no state of its own but a question inside "Start to accept": "Your device knows that Carol was removed (with the day, if the information file knows it). The new start has her in the team. Ask the admin." The device hands in its log end, so the admin sees the same with a button "Remove again". Once she is removed the question disappears by itself; if the admin says she belongs, the user confirms. Until then the device sends *nothing*, not only nothing into Carol's folders: no list of folders, no held edits.

## 7. The 25 most serious findings with an honest server

*Impossible* = the state cannot arise. *Step* = it can, and an ordinary step ends it. Leaks first.

| Finding | What happened | Now |
|---|---|---|
| SAE1r 08be408 | removed member back in the log after a refill | step: nobody ticked, information shown, R8. A wrong tick nobody could warn of stays possible |
| RHK dd2f1ed, RFr3 | removed member holds the current key after a restore | impossible: new keys for every shared folder |
| I10FIX a8a227e | removed member gets write access after a restore | impossible: G5 |
| R2L (r2-launder) | a private edit went out with a re-key | impossible: G7 |
| I23r1 | private subfolder opened by a queued sharing | impossible: no queue; and G7 |
| TLE1 c48dc15 | blocked sign-in valid again after a refill | impossible: new server id |
| SE6 bc04823 | item goes into the folder clicked last | **not covered**: an ordinary bug on the page; test |
| EVMr2 | new edit under a key a removed member holds | impossible: sealed when sent; server takes only the current key |
| I8 64d3e54 | phone writes under the old key | impossible: same |
| I10 1320c6f | team locked for good after refill and handover | impossible: old history is not replayed |
| D14TLA de687b6 | team locked after restore and handover | impossible: devices repair nothing |
| RFH1 3a2b151 | after a restore a folder is locked, the removal undone | impossible: same |
| N7d 3609711, I24b, I27b, I27c | restore undid a key change, person locked out | step: the information file has the new record; else "ask to be admitted" |
| GKr2 | a grant after a restore: desktop never syncs again | impossible: grants are not repeated |
| RN d6bd6d5 | one item stops a removal | impossible: G4 |
| RV 7d908f0, I21p fbb7e6b | handover in parts, cut in the middle | impossible: one request, no later key change |
| I12 4f5cd84 | team with only the page cannot finish a removal | impossible: nothing to finish |
| CL3 bcb5b06, SAQ2 5f0e667 | refill and handover threw away folder keys | impossible: opened keys are never deleted; content gets new keys |
| B3 e2cdc1f | phone's new item gone everywhere after a restore | step: it is an unsent edit until a pull shows it; then the list |
| GKD 3d8b0dd, SAc c9eb065 | grant came back without its key, reported as done | impossible: G3, G2 |
| I9 4069a52 | items missing after a refill | step: each device's list |
| N3 09cbc3b | other content at the same version counted as nothing lost | impossible: the list compares opened content |
| RNr1b | items sent apart from their key | impossible: one request |
| PD 024ea85, I13 c900aae | items of a lowered member, or a former admin, vanish | impossible: G3, their rows are signed again in the same request |
| EVM 5c63114 | edit and move at once, one lost | step: ordinary conflict; test |

## 8. What today's code each rule replaces

Users were looked up by a name search over the desktop modules; on page, phone and server only the functions themselves were found.

| Rule | Goes | Keep or move first |
|---|---|---|
| R1 | server `log_copy.py` and its calls in `main.py`, `dependencies.py`, `routers/sync.py`, `team_log.py`; the log-restore route and its rules: `_refuse_restored_keys`, `_refuse_revoked_authors`, `_refuse_restored_founder`, `_refuse_restored_admin_off_keys`; `restored_keys_refusal`, `revoked_author_refusal` (also in `core/src/server.rs`) | the information file of package s2 must also take the login records |
| R2, G2 | `rekey_abandon`, `lost_rekey_record`, `unnamed_removal`, `lost_log_key`, `team_log_withdrawn`, `rekey_log_wait`, `pre_proof_change`, `rekey_absent_accounts`; queues in `revocation` and `team_log_local`; in `sync_rekey` everything that rebases a stored batch; `sync_own_keys`; journals in `pending_states` and `key_rotation`; `readmit_member`. Page: `*WebRekeyJournal`, `*KekRotationJournal`, `rekeyWebOverLostKeys`, `sealToRotatedMembers` | `rekey_abandon.OWN_LOCAL_ENVELOPES_META` (used by `dek`, `sync_client`): replaced by "own keys never deleted". `key_wait.holders_of` (says who holds a missing key). `lost_log_key.forget_superseded_own_keys` (used by `sync_collect`): deleting keys stops. `key_rotation.org_recovery_*`. `rekey_net.stays_because`: becomes G4 |
| Edits sealed when sent | `_reseal_under_successors`, core `reseal_targets`; most of `rekey_trash` | `queued_base` (used by `sync_pull`, `sync_apply`, `misplaced`): becomes the general "made from" copy. `sync_held_edits._keep_replaced_fields` (ordinary pulls) |
| **G7** | server: "parent deleted" and "folder cycle" (`routers/sync.py`). Desktop: `team_folders_home` (189 lines), `misplaced` (458), `bring_home` (167), `drop_refused` (161), `sync_orphans` (152), `move_back` (91). Phone: `below_refused.dart` (424). Page: `bringWebFoldersOfRemovedHome`. Also `rekey_trash` (its part about folders above), core `folder_key.rs` and `revive.rs`, the server's table `write_acl` (4.7). Together 1,642 lines in seven files that defend against, or repair, a folder tree nobody has to believe any more | each file is looked at before it is deleted; its one principle, "the key decides who a copy is for, never the tree above it", becomes G7 |
| R3 to R6 | `reseed`, `key_resend`, `team_log_fork`, `team_log_forget`, `resync_went_back`, `saved_copy`, `log_put_back`, `lost_grant_keys`, rest of `sync_held_edits`; `full_resync` (473 lines) rewritten. Core: `fork.rs`, `fork_follow.rs`, `resolve.rs`, `rotated.rs`. Page: `followWebTeamLogFork`, `restoreWebTeamLog`, `webTeamLogPutBack`, `remakeWebLostTeamChanges`, `webLost*`, `handleForgetTeamPin`. Phone: `followServerTeamLog`, `_withdrawTeamRecords`, `forgetTeamLogPin`, `rejoin`, `_lostByServer`, `_heldThroughResync` | `reseed` also brings one account back to an empty server: now the start and "ask to be admitted". `team_migration.plan_team_log` and `found_team_log`: base of the start. `core/src/reapply.rs`: base of the list. `snapshots.reseal_unsent_copies`: a password change also reseals the saved copy |
| R7 | server `_cleanup_tombstones`, `_gc_clock`, `gc_floor_seq`, the 410 answer; `sync_reask`; "from zero" and live-state parts of `core/src/gate.rs` | the token check in `gate.rs` |

## 9. Questions for the user

Q1 to Q6, Q11, Q15, Q17 and Q18 change the approved plan or something people see; please decide them first. Two more differences only have to be told: a start is a record in the one log, not a new log (G8; the plan says a new log), and what others know can also forbid a tick (G5; the plan says it is only shown).

- **[Q1] Shared folders at the top, a move makes a new item.** Anna founded the team, and "Finance" hangs in *her* private folder. She hands over to Boris; then the database is lost. Boris's start cannot place Finance: Anna's folder is missing. *Proposed:* all shared folders stand at the top. An item moved into another shared folder gets a new id; its older versions stay visible on each desktop of the person that holds them (found through the delete mark). *Without it:* the start needs an exception, and 1,642 lines of repair stay. **Recommendation: yes.**
- **[Q2] What is ticked in advance** (changes R5, "own private items are ticked"). Boris's tablet was in a drawer for months. He presses OK, and his old bank password replaces the new one. *Proposed:* only what is newer here is ticked. *Without it:* old passwords win. **Recommendation: yes.**
- **[Q3] In the start the newest valid copy is ticked, not the server's** (changes R5, "everything from the server"). On Tuesday Anna takes her bank item out of a folder and shares the folder with Bob. The server goes back to Monday. *Without it:* the start gives Bob the bank item. **Recommendation: yes.**
- **[Q4] The information file also holds the sealed login records.** Bob changes his leaked password; the server goes back to last night. *Proposed:* the server takes the new record from the file, and the old password stays dead. *Without it:* the leaked password opens his vault until his first contact, or he is locked out until then. *Cost:* the file must be kept as carefully as a backup; package s2 changes a little. **Recommendation: yes.**
- **[Q5] Names in the signed log.** The server calls Carol's account "Boris"; Anna ticks "Boris", and Carol has all keys. *Proposed:* the admin signs the name when he admits somebody. *Without it:* he compares everybody's fingerprint at each start. *Cost:* the name of a former member stays in the log. **Recommendation: yes.**
- **[Q6] What stays on the device besides the keys** (the plan says: only the keys). After every start Bob would lose his settings, the fingerprints he confirmed and last month's version of a password. *Proposed:* what never came from the server stays. *Without it:* a screen that opens saved copies, and everybody sets up his device again. **Recommendation: yes.**
- **[Q7] The old admin after a handover.** *Today* Anna loses folders she held only as admin once Boris's device has made new keys; until then things wait. *Proposed:* she keeps a visible right until Boris takes it away; his screen asks at once. *Without it:* one waiting state stays. **Recommendation: yes.**
- **[Q8] New keys without the admin.** Bob changes his keys on Friday evening. *Today* he waits for the admin's device. *Proposed:* his own device seals the folders he may open anyway to his new key. *Without it:* one more waiting state. **Recommendation: yes.**
- **[Q9] A code at the first installation.** You install Sezam, and before you register a stranger who found the address becomes the admin. *Proposed:* the console prints a code for the first registration. *Without it:* first installation keeps rules of its own. **Recommendation: yes.**
- **[Q10] What a start ends.** On Tuesday Bob switches off a public link; on Wednesday the server goes back to Monday and the link works again. *Proposed:* after a restore all public links and invitations end and AI access is off, until made again. **Recommendation: yes.**
- **[Q11] The only admin has no device left.** Anna's laptop is stolen, then the database is lost. *Proposed:* with the operator's code another member may make the start, but nobody follows by himself: each person asks Anna, or joins the new team by invitation. *Without it:* the team is stuck for good. *A plain "compare the new admin's fingerprint" is not enough:* with it any member could make himself admin (this changes the last sentence of R6). **Recommendation: yes.** The program urges every admin to have a second device.
- **[Q12] The page keeps its rows.** Dana uses only the browser. She adds a password at noon; at three the server goes back to last night. It is gone without a list. *Proposed:* the page stores the sealed rows like every other device. *Cost:* about one more package; sealed content stays in every browser used. *Without it:* promise 2 needs the words "except what was typed only in a browser since the last backup". **Recommendation: yes, but after the rest works.**
- **[Q13] The upgrade is the first start.** One click on every device, once, in every team. *Without it:* separate steps to move folders, seal names and add names, each with its own failures. **Recommendation: yes.**
- **[Q14] Block at once in a long removal.** Anna removes Carol over a slow line and the upload breaks. *Without it:* Carol reads everything new until it succeeds. *Proposed:* she cannot sign in while the upload is open. **Recommendation: yes.**
- **[Q15] The device that knows of a removal sends nothing at all.** Peter's laptop knows Carol was removed; the start has her. *Proposed:* it sends nothing until the admin answers (the plan says: nothing into folders Carol can open). *Without it:* a list of held folders and edits, the kind of thing that grew before. **Recommendation: yes.**
- **[Q16] One trick of a lying server stays.** A server in an attacker's hands hides Anna's text from Boris, lets him write, then shows her his version as mere news. Hers is in no list; it remains only on her device, in the saved copy or among the older versions. *Proposed:* say so in promise 2. *Without it:* a new mechanism in every row. **Recommendation: accept it.**
- **[Q17] Another password on the server** (changes R5: "a newer password is sent again, proved with the account's key"). Boris changed his password on the laptop; the server went back and the file is lost. *Proposed:* he types the password the server has, once; then the newer one wins. If he has forgotten it, he asks to be admitted. *Without it:* whoever stole an old key could set the password. **Recommendation: yes.** *(28 December: a member who has forgotten the server's password uses `allow-key-reset`, as today; asking to be admitted is for people outside the team.)*
- **[Q18] The list leaves out mere news** (changes R5: "what the server has differently"). Peter was away for a week; colleagues changed forty items, and his device knows the server lost nothing of his. *Proposed:* these forty are not listed, they simply arrive. *Without it:* the one text that matters is lost among them. **Recommendation: yes.**

## 10. Known limits

- **A folder key opens the past of that folder.** Whoever gets a folder's key can, together with a lying server or an old backup, read what was deleted under the same key earlier. As today. An honest server shows it to nobody.
- **A removed person can get something new after a loss** if the information file is lost or went back too, and nobody who knew has been in contact (MODEL.md, section 4). In the same way an old password can work again.
- **A damaged row plus a loss.** If a program damaged a row, and after a loss the start puts an older copy in its place, and that is edited before the owner of the lost text returns, his text is in his saved copy, but the list does not show it.
- **An old text chosen by hand, and a second loss.** The admin ticks an older text in a start, and the server is lost again before any device pulled it: he has to choose it again.
- **A lying server** can still withhold, repeat and delay; and [Q16].
- **A clock that was wrong** blocks nothing (G6). It can tick an older text when the list is opened much later, and an older password can come back when the person types it. Every text stays among the older versions.
- **A private folder that opens for nobody**, only with four misfortunes together: its only device is lost, the server goes back to before the folder, the information file is lost or went back too, the password is changed, and then a later backup with the folder comes back (MODEL.md, section 3). For the manual: copy the information file apart from the disk image.

## 11. The honest count

| | Today | First version | Now |
|---|---|---|---|
| Rules | not countable: spread over the modules of section 8 | 5 ground rules + R1 to R8 | **8 ground rules + R1 to R8** |
| Kinds of messages | not counted | 12 | **12** |
| Kinds of things on the server | not counted | 11 (+ 1 file) | **11 (+ 1 file), with 2 fields fewer** |
| Kinds of things on a device | not counted | 9 | **9** |
| Side notes on a device | 72 | 1 | **1** |
| Kinds of waiting | 26 | 4 | **4** (unsent, conflict, no place, does not open) |
| Device states | not counted | 6 | **6** |

Counted are the lines of the tables. One line of the server table bundles seven small things that stay as today (invitations, public links, audit and so on).

Three ground rules were added (G6, G7, G8). They took away: two fields on the server, the rule "not changed since this start", the held-back login record with its button, the case "the admin's device refuses to start", the separate conversion steps of the upgrade, and the folder-tree checks of server and device.

**Exceptions that remain, all of them:**
1. A row that does not open, or whose writer may not write there, is named and left (G4, against G3).
2. The list leaves out what is only news (section 2, step 4).
3. What exists only on this device survives "download again" [Q6].
4. A person may write one kind of record into the log himself: his own new keys.
5. A waiting server still takes two things: log ends and the start.
6. The page has no rows, so it lists only its unsent edits (ends with [Q12]).
7. A signed handover from a foreign log is believed, though nothing else from it is (G5).

## Appendix: the model

`model/README.md` says how to run it; MODEL.md has the results. Compared with the first model it also knows: two shared folders, moves, the sharing of a private folder, who signed each row and whether he might, items only their creator may edit, a forgotten password with printed shares, a member who takes the role with the operator's code, a former admin who signs a right on an old log, a forged row on a lying server, and "download again" from Settings.
