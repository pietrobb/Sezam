# The model of the simplified rules: results (second version)

27 December 2026. The program in `model/` (see its `README.md`) is `SPEC.md` written as one function per message. It tries **every order of events** in small worlds. Sezam itself was neither run nor changed. The first model followed the first specification; this one follows the revised one and knows the attackers' stories.

Words: a **start** is the record by which the admin, after the server lost data, says what the team is now. The **information file** lies beside the backups and holds the signed team records and the newest login records. A **login record** holds a person's keys, sealed with his password.

## 1. Result

**With an honest server the revised rules keep the new promise in every world searched, as the text stands: no "reading" has to be chosen any more.** 66 small worlds were searched **to the end** (5.4 million states), 16 larger ones to a depth (6.4 million states).

1. *No key or content for somebody the sealing device knows as removed:* holds everywhere, also with a lying server. Section 4 has the stories where nobody could know.
2. *Nothing typed disappears without a list and a file:* holds, with three named limits: a browser that keeps no rows ([Q12]; with rows it holds), a row a program had damaged, and an old text the admin chose by hand in a start when the server is lost a second time before anybody pulled it. **With a lying server it does not hold** in one trick ([Q16], section 5).
3. *From every state a way to "everybody synchronised", dropping nothing unsaved:* holds with one start and at most one "accept" per device. One kind of person needs one step more: whose personal keys changed after the backup, while the admin's device knows only the old ones, asks to be admitted. If a former admin made a start by mistake, it is one more of each. If the only admin has no device left, it needs [Q11].
4. *Every state has a sentence; there are 6 device states:* holds. Without a loss nobody ever sees a trouble state.

## 2. Worlds

Anna (admin), Boris and Carol with one to four devices, one or two items, up to two shared folders, one backup at any moment. In every world, in every order: each message, its loss before or after the server took it, a crash between any two steps, a start given up half way, a device that stays away. A loss of the server is a backup restored by the command, a disk image put back without it (with or without the information file), or an empty database.

| Group | To the end: worlds, states, longest story | Only to a depth |
|---|---|---|
| Removal, handover, lower right; the file may be lost | 9; 193,000; 27 steps | 2 (18 steps): "removal", "removal of a member with a device" |
| New keys, changed passwords | 6; 810,000; 39 | |
| Edits, deletions, damaged rows | 4; 842,000; 32 | 1 (12): "edits" |
| Browser; joining | 5; 248,000; 29 | |
| Two and three losses | 10; 1,311,000; 49 | |
| Lost device, needless start, wrong ticks, former admin | 17; 1,455,000; 41 | 3 (11 to 12): the "rare pairs" |
| The attackers' stories | 10; 140,000; 32 | |
| No loss | 2; 229,000; 17 | |
| Five devices | | 1 (**only 4**): "everybody" |
| Lying server | 3; 156,000; 30 | 9 (8 to 18) |

A world searched to a depth had 400,000 states and was stopped there.

All 49 pairs of failures and all 88 serious triples occur together in at least one world (`coverage.py`). This means that the failures were *allowed* in one world and every order was tried, not that all of them met in every story. All final runs: about 105 minutes of computing, two processes, under 2 GB.

## 3. What the new model changed in the rules

It was run while the rules were being revised, and it found six stories nobody had reported. None needed a new ground rule; two added a condition (the handover, the open request).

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

An old password works again only if the file was lost or went back, or if only the lost server knew the change. *For the manual:* copy the information file off the machine, apart from the disk image.

**A folder key opens the past of that folder.** Anna shares a folder with Boris; a backup from before comes back; it holds a text she had already replaced or deleted, under the key he now has. An honest server does not show it to him, and the start seals it for nobody. A lying one could.

## 5. A lying server

It keeps every old state, goes on from any of them, claims a loss, leaves out rows, mixes old rows with a new log, takes a row a removed person wrote with an old key. *Nobody gets a key or a text the sealing device knows he may not have, and the admin signs no forged row that his device had not taken before.* What it can do: make one of your own texts miss from the list. It shows two devices two histories, or says "I know your last commit" when it does not (now or one step earlier); then its text counts as news. Yours stays in the saved copy or among the older versions on your device [Q16]. Nine of these 12 worlds were searched only to a depth.

## 6. Mistakes and other rules put in on purpose

**All 19 mistakes were found** (steps of the shortest story): conflict stops a removal 1, no operator code 2, missing means deleted 2, removal waits 3, the tree decides 3, old login record wins 4, envelopes not checked 4, sealed when typed 4, writes while waiting 4, no information file 5, commit token only for own commits 5, shared folder hangs in the founder's folder 5, no token check 6, old own key deleted 6, queue of team changes 6, newer information ignored 7, no R8 9, an open request survives a new login record 14, no start number 17.

**All 21 other rules were found, too.** These are the old readings and the attackers' stories; each shows that a sentence of SPEC.md is needed:

| Other rule | What happens (steps) |
|---|---|
| A start is accepted by comparing its maker's fingerprint | a member makes himself admin, and devices follow (3) |
| Rights in a start come from the handed-in logs | a former admin gives a right back with an old signature (8) |
| A start seals the server's rows, not the device's | an old private text opens for somebody who never was to have it (8) |
| The server alone checks who wrote a row | the admin signs a forged row (4) |
| The server ignores login records in the information file | an old password works again (3) |
| Printed shares only through the server | after a loss the admin cannot start (4) |
| The screen does not show rights | a right comes back unseen (5) |
| The list ticks what the server lacks / only own edits | "OK" leaves a newer text in the file (7) / puts an older one over a newer one (9) |
| The list shows only unsent edits | a text disappears without a list (7) |
| Only one saved copy is kept | the same, after two losses (9) |
| The copy is made before the download | the same (5) |
| A row that does not open is skipped silently | device and server differ for ever (8) |
| Numbers "one more" instead of the time | an older text wins (14) |
| "Download again" also from an older state | the device seals for somebody it knew as removed (7) |
| Team change on rows the device has not seen | a text is gone with the next loss (6) |
| Only a start that continues my own log | nobody may start (11) |
| The only admin has no device: nobody starts | stuck for good (6) |
| A start does not keep the creator | he may not edit his own item (3) |
| Any unknown record proves a loss | *only* a second "accept" (17) |
| One's own earlier edit is a conflict | *only* a needless question (4) |

Three prove little. The two marked *only* are about comfort. And without a *start number* only a second click appears, because one log for ever (G8) and R8 now catch the rest; the number stays because G6 gives it for nothing. And the first version's reading "a lost device's older login record is held back" is no longer a choice at all.

## 7. What the model cannot prove

- That a **program** follows the rules. It shows only that the rules fit together.
- The **keys of private folders**: this version of the model does not know them. The last check added them to a copy: with the login record alone, a changed password plus a restore leaves private items that open for nobody (3 steps); with "the login record includes them" the story is gone in the worlds "browser" and "password", both searched to the end. SPEC.md now says so.
- Anything about a **longer story** than these worlds allow: more than three people, two shared folders, one backup, three losses. In the worlds searched to a depth, a mistake that needs more steps would not be seen.
- **Names, fingerprints and certificates.** That people compare the code with *their* admin is assumed; that they read the rights beside a name is not.
- **Joining another team with an old vault** [Q11], folder trees inside a shared folder, links, AI access, audit, sign-ins, parts of a large upload, no sign-in during a long removal [Q14], a wrong clock, the upgrade itself [Q13]. These rest on the text only.
- **Members with changed programs** beyond three stories: taking the role with the code, signing a right on an old log, writing a row with an old key.
- That a lying server can do nothing else. It was given the tricks above, not every trick.
- The search stores states as 8 byte hashes and treats states as equal that differ only in names and in unused history; a mistake there could hide a story.

## 8. Questions for the user

They are in SPEC.md, section 9. The five of the first model: 1 is answered (yes, but from a foreign log only "who is admin" is believed), 2 is [Q11], 3 became [Q2], 4 is no longer needed because of [Q4], 5 is [Q16].
