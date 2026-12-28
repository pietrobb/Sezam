# The model of the simplified rules: results (third version)

28 December 2026. The program `model.py` (see README.md) is RULES.md written as one function per message. It tries **every order of events** in small worlds. Sezam itself is not run here: whether the program follows the rules is asked by `replay.py`. The first model followed the first specification; the second the revised one, with the attackers' stories. This third one adds what its last check asked for: the keys of private folders, two different backups, a server clock that was wrong, and an exact count of who has to ask to be admitted.

Words: a **start** is the record by which the admin, after the server lost data, says what the team is now. The **information file** lies beside the backups and holds the signed team records and the newest login records. A **login record** holds a person's keys, sealed with his password.

## 1. Result

**With an honest server the rules keep the new promise in every world searched, since four sentences were changed (section 3).** Word for word, the text of 27 December broke in four places. All four were found in worlds the second model did not have: two concern the keys of private folders, two a clock that was wrong. Everything the second model showed was found again. 89 small worlds were searched **to the end** (9.7 million states), 20 larger ones to a depth (8.0 million states).

1. *No key or content for somebody the sealing device knows as removed:* holds everywhere, also with a lying server. Section 4 has the stories where nobody could know.
2. *Nothing typed disappears without a list and a file:* holds, with three named limits: a browser that keeps no rows ([Q12]; with rows it holds), a row a program had damaged, and an old text the admin chose by hand in a start when the server is lost a second time before anybody pulled it. **With a lying server it does not hold** in one trick ([Q16], section 5).
3. *From every state a way to "everybody synchronised", dropping nothing unsaved:* holds with one start and at most one "accept" per device. Some persons need **exactly one step more, and one "Admit" of the admin**: they ask to be admitted. The program counts them and accepts only these kinds: (a) his personal keys changed and the admin's device, or the log the server runs on, does not know the new ones; (b) he joined later than the admin's device or that log knows; (c) the admin did not tick him; (d) he has neither a device nor a login record any more: he joins by invitation. In one rare order (his other device brings a newer login record while his request is open) he asks twice. If a former admin made a start by mistake, it is one more of each. If the only admin has no device left, it needs [Q11].
4. *Every state has a sentence; there are 6 device states:* holds. Without a loss nobody ever sees a trouble state.

## 2. Worlds

Anna (admin), Boris and Carol with one to four devices, one or two items, up to two shared folders, one backup at any moment, in ten worlds two. In every world, in every order: each message, its loss before or after the server took it, a crash between any two steps, a start given up half way, a device that stays away. A loss of the server is a backup restored by the command, a disk image put back without it (with or without the information file), or an empty database.

| Group | To the end: worlds, states, longest story | Only to a depth |
|---|---|---|
| Removal, handover, lower right; the file may be lost | 9; 193,000; 27 steps | 2 (18 steps): "removal", "removal of a member with a device" |
| New keys, changed passwords | 6; 749,000; 39 | |
| Edits, deletions, damaged rows | 4; 842,000; 32 | 1 (12): "edits" |
| Browser; joining | 5; 244,000; 29 | |
| Two and three losses | 10; 1,303,000; 49 | |
| Two losses and two different backups (new) | 5; 278,000; 42 | |
| A new private folder (new) | 12; 3,090,000; 28 | 4 (9 to 14) |
| A server clock that was far ahead (new) | 6; 1,066,000; 34 | |
| Lost device, needless start, wrong ticks, former admin | 17; 1,446,000; 41 | 3 (11 to 12): the "rare pairs" |
| The attackers' stories | 10; 138,000; 32 | |
| No loss | 2; 229,000; 17 | |
| Five devices | | 1 (**only 4**): "everybody" |
| Lying server | 3; 156,000; 30 | 9 (8 to 18) |

A world searched to a depth had 400,000 states and was stopped there.

All 49 pairs of failures and all 88 serious triples occur together in at least one world (`coverage.py`). This means that the failures were *allowed* in one world and every order was tried, not that all of them met in every story. All final runs were made with one frozen program: about 3 hours of computing in two processes.

**Compared with the second version:** of its 82 worlds, 66 give exactly the same numbers. Three differ only in a count that is new ("a start leaves out an item"). In "private folder shared" nobody types any more into a folder that is not shared yet. The other 12 have fewer states, or other ones, because the second model did not follow the text in two points: at a start, a newer login record of the server with the same password is now taken first, before the device puts its own over it; and a private row goes out only when the server has the login record it belongs to. With these two points put back as they were, all 12 give the old numbers exactly. No old finding is gone. All 40 old runs of mistakes and other rules end in the same way.

## 3. What the model changed in the rules

### This version: four places where the text of 27 December breaks

Each was found by the program; the number of steps is that of the shortest story. The sentence that closes it was tried and is the default of the program; the switch in brackets brings the text of 27 December back. **RULES.md has had the new sentences since then.**

1. **A newer login record without the key of a new private folder** (`folder_keys`). Anna makes a private folder on her laptop. Before the laptop sends it, she changes her password there and types the new one on her desktop. Then database and information file are lost, before the laptop had the server's answer. The laptop makes the start with its older record and sends the folder with its key. Then she types the password on the desktop, and the desktop's newer record, which does not know the folder, replaces the server's. The item is on the server, and its key is not: a new device cannot open it, and if the laptop is lost, nobody can (5 and 8 steps). *Proposed:* **"The server takes a login record only if it contains the key of every private folder that the server's own record has. The device opens that one, with the password in use or the one just typed, and takes the keys along."** The server can check it without reading anything: it compares the names of the folders, as it does today at a password change (`server/app/routers/sync.py:721-729`).
2. **Two login records with the same number** (`more_keys`). A private folder made later adds its key to the record, and the text does not say whether the record is newer then, or whether the information file gets it. If not, a second loss brings back the folder without its key (9 steps with one backup, 7 with two). *Proposed:* **"A new private folder does not change the number of the login record. Of two records with the same number and password, the one with more folder keys is the newer one: the server, the information file and every device take it, and a device that has more keys than the server gives them back by itself. A row in a new private folder is taken only on top of the login record this device has; if the server has none or another one, the record goes first."** A new number for each new folder was tried, too, and is wrong: then a device that has not heard of a new password makes the old one look newer (8 steps).
3. **No number later than tomorrow** (G6; `late_numbers`). Anna sends a text while the server's clock is ahead. The database is lost, the clock is put right. The start, or the text sent back from the list, has a number far ahead, and the server refuses it until the real time has caught up, perhaps for years (4 steps). The same happens to a login record and to a second start. *Proposed:* **"The server takes no number above 2,000,000,000, except one more than the last number it has for that thing."** So no check looks at the clock, and there is always room for "one more" (a row can hold 2,147,483,647). Numbers from the wrong hour are taken like others.
4. **A clock that was wrong ticks the wrong copy** (section 10 says "nothing is lost by it"; `late_ticks`). Boris sends a text in such an hour; the clock is put right, a backup from before is restored. He types a newer text and sends it, before he looks through his list. The list shows the older text, ticked in advance, because its number is far ahead. "OK" puts it over the newer one, and that is in no list any more (15 steps). *Proposed:* **"A copy whose number is later than the server's time now is never ticked in advance over another one; both are shown."** The answer of the server has to say its time.

One gap stays open, and only with four misfortunes together: Boris made a private folder; the only device that had its key is lost; the server goes back to a backup from before the folder, and the information file is lost or goes back with it; he changes his password; then a *later* backup, with the folder, comes back. The folder is on the server and opens for nobody. As long as the information file stays, it cannot happen (world "new folder, two backups, one lost", searched to the end). Sealing the folder keys for the person's own key instead of his password would probably make it rarer still, but changes a sealed format; I tried it only in a sketch and do not propose it.

What stays of a wrong clock: who opens the list only when the real time has passed that number finds the older text ticked again (the model does not try this: its clock is always far ahead); "OK" then replaces the newer text, which stays only among the older versions of the item. And an older password with a number from the wrong hour comes back when the person types the password the server has.

### The second version: six stories nobody had reported

It was run while the rules were being revised. None of the six needed a new ground rule; two added a condition (the handover, the open request).

- **Unsent edits in a start.** Boris's text is damaged on the server. Anna's start sends her own unsent edit in its place, with a newer number, and Boris's device takes that for news. *Now:* unsent edits are not part of a start.
- **Two logs, each naming the other.** A former admin makes a start by mistake, Boris follows, an older backup comes back: Anna's log names Boris and Boris's names Anna. Nobody may start. *Now:* a start may continue any known signed log that names its maker as admin.
- **A role for somebody who cannot sign in.** Boris loses his only device, the server his login record; Anna hands him the role. *Now:* the server refuses.
- **An old password in a half-made start.** A disk image with an opened start is put back; finishing it brings the admin's old password back. *Now:* a start obeys the one rule for login records.
- **An information file that forgets.** A member seizes the role; his start replaces the file, and nobody can tell Anna any more that Carol was removed. *Now:* the file only grows.
- **An old password that comes back with a request.** Boris made new keys and a new password on his laptop. After a loss his phone, which knows neither, asks to be admitted; then the laptop gives the server the newer password; then Anna admits, and the old password is back. *Now:* a login record the server takes ends an open request of that person. (A first cure, a check at "Admit", did not close it; the model showed that.)

## 4. When a removed person gets something new

Always after a loss, and only if the information file was lost or went back with the disk image:
- **A device knew, but had not been in contact.** Boris's laptop knows that Anna removed Carol. Database and file are lost. Anna starts on a device that does not know and ticks Carol. Boris's device then says so and sends nothing (R8), but the shared items are already open to Carol.
- **No device knew:** the same, and the reply to the removal was lost. Only Anna's memory helps.
- **The old list runs unnoticed:** a disk image is put back *with* the file, without the command. Until a device that knows more synchronises, new text goes out under the old key, a removed person can also write, and a former admin is admin. What Anna's device takes over in that time counts as written by a member. No tick is needed.
- **A right given back:** the same three stories with "Finance taken away" instead of "removed". The screen shows the right beside the name; who ticks without reading gives it back.

An old password works again only if the file was lost or went back, if only the lost server knew the change, or if its number is from an hour when the server's clock was ahead (and the person types it). *For the manual:* copy the information file off the machine, apart from the disk image.

**A folder key opens the past of that folder.** Anna shares a folder with Boris; a backup from before comes back; it holds a text she had already replaced or deleted, under the key he now has. An honest server does not show it to him, and the start seals it for nobody. A lying one could.

## 5. A lying server

It keeps every old state, goes on from any of them, claims a loss, leaves out rows, mixes old rows with a new log, takes a row a removed person wrote with an old key. *Nobody gets a key or a text the sealing device knows he may not have, and the admin signs no forged row that his device had not taken before.* What it can do: make one of your own texts miss from the list. It shows two devices two histories, or says "I know your last commit" when it does not (now or one step earlier); then its text counts as news. Yours stays in the saved copy or among the older versions on your device [Q16]. Nine of these 12 worlds were searched only to a depth.

## 6. Mistakes and other rules put in on purpose

The number is always the steps of the shortest story up to the last failure or message that matters; the way out that then fails is not counted. (The second version counted it in some lines, so some numbers are lower here; the stories are the same.)

**All 21 mistakes were found:** conflict stops a removal 1, commit token only for own commits 1, sealed when typed 1, the tree decides 1, no operator code 2, missing means deleted 2, shared folder hangs in the founder's folder 2, removal waits 3, old own key deleted 3, login record alone, without the folder keys 3 (new), changed personal keys are not ticked although the admin's device knows them 3 (new; it shows that the program notices one request too many), old login record wins 4, envelopes not checked 4, writes while waiting 4, no information file 5, no token check 6, queue of team changes 6, newer information ignored 7, no start number 8, no R8 9, an open request survives a new login record 14.

**All 28 other rules were found, too.** These are the old readings, the attackers' stories and the text of 27 December in the four places of section 3; each shows that a sentence is needed:

| Other rule | What happens (steps) |
|---|---|
| A start is accepted by comparing its maker's fingerprint | a member makes himself admin, and devices follow (3) |
| Rights in a start come from the handed-in logs | a former admin gives a right back with an old signature (8) |
| A start seals the server's rows, not the device's | an old private text opens for somebody who never was to have it (8) |
| The server alone checks who wrote a row | the admin signs a forged row (4) |
| The server ignores login records in the information file | an old password works again (3) |
| Printed shares only through the server | after a loss the admin cannot start (2) |
| The screen does not show rights | a right comes back unseen (5) |
| The list ticks what the server lacks / only own edits | "OK" leaves a newer text in the file (7) / puts an older one over a newer one (9) |
| The list shows only unsent edits | a text disappears without a list (7) |
| Only one saved copy is kept | the same, after two losses (9) |
| The copy is made before the download | the same (5) |
| A row that does not open is skipped silently | device and server differ for ever (4) |
| Numbers "one more" instead of the time | an older text wins (14) |
| "Download again" also from an older state | the device seals for somebody it knew as removed (7) |
| Team change on rows the device has not seen | a text is gone with the next loss (6) |
| Only a start that continues my own log | nobody may start (7) |
| The only admin has no device: nobody starts | stuck for good (3) |
| A start does not keep the creator | he may not edit his own item (3) |
| Any unknown record proves a loss | *only* a second "accept" (6) |
| One's own earlier edit is a conflict | *only* a needless question (4) |
| In a start, the admin's own copy counts only if its writer is ticked (the old section 3, step 4) | the admin presses OK, and an item his own device holds is gone (5) |
| The newer login record wins with what is in it, and one more key does not count (the text of 27 December) | a private item is on the server without its key (5) |
| The newer login record wins with what is in it | if the device with the key is lost, the item opens for nobody (8) |
| One more folder key does not make a login record newer | the same after two losses (9) |
| Each new private folder gives the login record a new number | an old password replaces the newer one (8) |
| No number later than tomorrow: an edit / a second start / a password (the text of 27 December) | the text or the start is refused, perhaps for years (4 / 6 / 5) |
| Numbers from the wrong hour are ticked like others (the text of 27 December) | "OK" makes a newer text disappear (15) |

Three prove little. The two marked *only* are about comfort. And without a *start number* only a second click appears, because one log for ever (G8) and R8 now catch the rest; the number stays because G6 gives it for nothing. And the first version's reading "a lost device's older login record is held back" is no longer a choice at all.

## 7. What the model cannot prove

- That a **program** follows the rules. It shows only that the rules fit together; replay.py tells its stories to the program.
- The **keys of private folders** are now in the model: each private item lies in a folder of its own, and its key is in the login record and nowhere else. Not in it: an item moved between two private folders, two new folders at the same time, a lying server together with a new private folder.
- A **wrong clock** is in the model once: far ahead for a while, then right. Not in it: a clock that is behind, one that is wrong twice, or one that goes back slowly.
- Anything about a **longer story** than these worlds allow: more than three people, two shared folders, two backups, three losses. In the worlds searched to a depth, a mistake that needs more steps would not be seen.
- **Names, fingerprints and certificates.** That people compare the code with *their* admin is assumed; that they read the rights beside a name is not.
- **Joining another team with an old vault** [Q11], folder trees inside a shared folder, links, AI access, audit, sign-ins, parts of a large upload, no sign-in during a long removal [Q14], the upgrade itself [Q13]. These rest on the text only.
- **Members with changed programs** beyond three stories: taking the role with the code, signing a right on an old log, writing a row with an old key.
- That a lying server can do nothing else. It was given the tricks above, not every trick.
- The search stores states as 8 byte hashes and treats states as equal that differ only in names and in unused history; a mistake there could hide a story.

## 8. Questions

They are answered in RULES.md, section 9. The five of the first model: 1 is answered (yes, but from a foreign log only "who is admin" is believed), 2 is [Q11], 3 became [Q2], 4 is no longer needed because of [Q4], 5 is [Q16]. The four sentences of section 3 change nothing a person sees, except that a copy from a wrong hour is not ticked.
