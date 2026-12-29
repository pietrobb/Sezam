# Simplification plan (approved by the user, 27 Dec 2026: "Zjednoduš to takto")

> **Clean start (the user, 28 December, evening).** Sezam is installed nowhere and nobody uses it. No vault, database, log, backup or program from before the first release has to be read, converted or answered. Everything in this text that exists only for them falls away; `plan/clean-start.md` says what, package by package. Not "old" in this sense: a backup or a device of last week made by the same program, a device offline for months, a program one release behind after the first release.

What the user approved: after a data loss on the server the admin confirms the valid state; team changes only online and whole; the server backs itself up, also after each team change; every loss has one way out; a small model tries ALL orders of events before anything is deleted; an exception is never added without asking him. Teams stay the main use (2 to 100 people, one database, each sees only his folders). Encryption stays. Signed rights (team log), handover of the admin role and three clients stay.

Basis: scratchpad/rootcause/design-cut.md with the conditions of attack-failures.md (section 5) and attack-security-and-cost.md (section 4). Read all three.

## The new promise (replaces D4 point 1 and the "x1" rule for cases that start with a server loss)
1. No key or content reaches somebody who is not a member with the right to it, and no forged change is accepted (unchanged, also with a lying server).
2. Nothing a user typed disappears without being listed and saved.
3. After a loss on the server the team is synchronised again after ONE procedure by the admin and ONE confirmation on each other device. No device is left without that way out. (Made exact by the model, 28 Dec 2026: who joined or changed his keys after the backup, or was not ticked, asks once to be admitted.)
4. With no loss on the server, a cut, crash or lost reply never locks out and never loses (unchanged).

## Rules
R1 Whole database. The server's database is complete or the server does not run. An upgrade migrates it in numbered steps. Backup by itself: daily and after every team change (joined over a short time), kept outside the database, a documented set to copy off the machine. Restore is one command. No repair of a single lost table (log_copy goes).
R2 Only item edits wait offline. Invite, remove, share, change a right, hand over the role, change keys or password: online, one request, all or nothing. Refused or no reply = "not done, try again"; if only the reply was lost, the next pull shows it done. Nothing about it is queued. A removal works on the server's current copies: an open conflict, an unsent edit or an item that does not open never stops it. Edits are sealed when they are sent, with the key valid then.
R3 "The server lost data" is one state. A device is in it when the server does not know the last commit this device SAW (its random token), or its log lacks the end of the log the device holds. Old backup, empty server, lost log: the same state. Reading and editing go on, nothing is sent. The server refuses writes from the restore command on (and once somebody shows it a signed continuation of its own log) until the new start.
R4 New start. Only an admin, on one chosen device, with a one-time code from the operator. It carries a start number that only grows (inside the signed first record), so any later start wins over an earlier one, also after a second restore. The admin's device first does "download again" (R5), shows PEOPLE with nobody ticked in advance (only if nothing was lost, a button "Tick everybody", approved 28 December), and next to them what is known from elsewhere: log ends handed in by other devices, and a small file written beside the backups after each team change ("Karol removed on Tuesday"). These are information only; they never restore a right or a key. It signs a new log ("what the team is now"), new keys for every shared folder, shared items sealed and signed again, authorship and ownership of items kept, printed recovery shares keep working or the screen says they must be made again. One transaction on the server; ends all sign-ins; accounts not ticked are blocked.
R5 Download again. One procedure for every device that cannot simply continue: save the whole vault to a file, keep the account's own keys (all old private keys too), take everything else from the server WITHOUT EXCEPTIONS, then one list of what this device has and the server lacks or has differently. The person's own private items are ticked in advance; the rest by the user. Ticked rows become ordinary new edits. A newer login record (password) of this device is sent again, proved with the account's key.
R6 No device follows a log that does not continue its own, except a start with a higher number signed by the admin its own log names, after one click. Otherwise the admin's fingerprint is compared as on the first day.
R7 (candidate) Delete marks are never collected, so "missing" always means "the server does not know it"; the 90-day state and the 410 answer disappear.
R8 (candidate) A device that knows of a removal the start lacks says so to its user and to the admin, and sends nothing into folders that person can open until the admin has answered.

## Stop lines
- Stored side notes (*_META, 70 real ones) and waiting states (26) may only fall. A test counts them.
- "Download again" has no exceptions. The first one somebody needs is a question for the user, not for a reviewer.
- If the model needs a rule that is not above, stop and ask the user before any code is deleted.
- Old recovery code may be deleted before its replacement is there: the user said yes on 29 December ("áno, môžeš"; nobody uses Sezam yet). Nothing is released until the new start (4.4 to 4.6) and the rehearsal (4.7) are done.
- A package that fails two reviews is made smaller or dropped.
- Random runs only inform (rule of 3 December); what blocks: CI on push, the model, the new promise.

## Order
0. Base: 16893f6 (9a7b17a + I19 to I23, I25; all reviewed). I24, I26 to I30 are not finished; ordinary-use parts of I28 are looked at again in step 3.
1. Server: whole database, migration, backup, restore (2 packages).
2. Specification + complete model of R2 to R8 (gate: the user hears the result before deletion starts).
3. Team, key and password changes only online, in one request (about 4).
4. Loss state, new start, download again; old recovery deleted (about 5).
5. Tests, random model and documents reduced (about 2).
