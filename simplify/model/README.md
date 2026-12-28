# The model of the simplified rules

A small program that knows the rules of `../SPEC.md` and tries **every order of events** in small worlds. It uses only the
Python standard library and touches nothing of Sezam. Results: `../MODEL.md`.

    source /tmp/claude-0/s/307991339862/scratchpad/venv13/bin/activate
    python run.py list                                   # all worlds
    python run.py "removal"                              # one world, to the end
    python run.py "removal" limit=200000                 # stop at so many states
    python run.py "private edits" "pretick=own"          # another rule in one place
    python run.py "tiny" "mistake=no file"               # a mistake put in on purpose
    python run.py "new folder, admin" "folder_keys=as the record has them" "more_keys=same record"   # SPEC.md word for word
    ./batch.sh OUTDIR "tiny" "keys;limit=300000" ...     # many runs, two at a time
    ./all.sh OUTDIR                                      # every world (absolute path)
    ./readings_and_mistakes.sh OUTDIR                    # every other rule and every mistake
    python summary.py OUTDIR                             # table and shortest stories of these runs

| File | Content |
|---|---|
| `model.py` | what is stored, one function per message, the failures, all events of one state, "everybody does what his device says" |
| `run.py` | the search, the properties, stories in plain sentences |
| `worlds.py` | the worlds: devices, items, which events and how many of each |
| `results/` | the final runs of MODEL.md, one JSON line per run with all shortest stories |
| `summary.py`, `coverage.py` | table and shortest stories of many runs; which pairs and triples of failures were searched to the end |

**The program does not follow the text of SPEC.md of 27 December in four places**, because word for word the text breaks there. The
default is the sentence proposed in MODEL.md, section 3; the switches `folder_keys`, `more_keys`, `late_numbers` and `late_ticks`
bring the text back.

## How to read it

- A state holds: the server's database, the information file, the backups, each device, and three things only the reader may
  see: what the admin really decided (`truth`), who ever got which folder key (`holders`), and which text was typed with which
  other text in view (`typed`).
- A function for a device reads only that device and the server's answer. *People* know what they decided: whom they removed,
  that they handed the role over, their passwords.
- There is no event "the reply was lost": a device learns only by pulling (G2), so a lost reply or a crash after sending is the
  message without the pull after it. A refused or lost request changes nothing (G1). A start given up half way is "opened"
  without "finished", or opened again on another device.
- Each private item lies in a private folder of its own. The key of that folder is in the login record (`Login.own`, one bit per item)
  and nowhere else; a private row opens only with it. A folder made later (worlds "new folder ...") sends its key with its row, into
  the login record the server has, under the same number. A device keeps every folder key it once opened.
- In the worlds "clock ..." the server's clock is far ahead for a while. Numbers given then are 40 and more (starts: 50 and more);
  afterwards the clock gives lower ones again. What "one more than the last number" means is kept exactly.
- Keys, tokens and texts are numbers from 100 to 999. Two states are the same if they differ only in these numbers, in which of
  two like devices of one person is which, or in the numbers of G6 while their order is the same. Of the log before a start that
  everybody knows, only its result is kept. States are stored as 8 byte hashes; with a few million states, the chance that two
  different ones were taken for the same anywhere is below one in a million.
- The search goes breadth first, so the first story found is a shortest one.

## What is checked

| Nr | At | Broken if |
|---|---|---|
| 1 | each step | a row is sealed with a key held by somebody the sealing device knows as removed or lowered; a removed person can read something new although nothing was lost, or although a device had told the server; a start gives somebody a text he was never to have; the admin signs, or a device takes over, a row of somebody who by its own log may not write there; a device follows somebody who made himself admin; the server takes a change while it waits; the admin's device is in step and a removal is refused; an older login record replaces a newer one |
| 2 | each step | a text is no longer on the server, on a device, in a list, and nobody replaced or dropped it with it in view; "OK" puts an older text over a newer one, or leaves one's own newer one in the file; the creator of an item may not edit it; the admin pressed OK in a start, and an item his own device holds is gone; a private item on the server opens for nobody |
| 3 | each state | no more failures, everybody does what his device says (`next_way_out`): it ends in a circle, or a device has no step, or more than one start or more than one "accept" per device is needed, or somebody must ask to be admitted who is not one of the kinds of person counted below, or asks more than once; or at the end his next new device could not open a private item |
| 4, 5 | each state | `state_of` gives one of six names for every device and `SENTENCE` has a text for each |
| 6 | each state | a device says "in step" and has other rows than the server |
| 7 | each state | nothing was lost, and a device says "Server lost data", "Start to accept" or, for a member, "Not in the team" |

A text a person has dropped or replaced with it in view no longer counts for number 2, until somebody picks it again.

"Counted" findings are no breach of the specification: they are the known limits of SPEC.md, section 10. MODEL.md, section 4,
explains them.

**Who asks to be admitted** (`more_steps` in `run.py`). Allowed once, and counted with the reason: his personal keys changed (three
cases); he joined later than the admin's device or the running log knows; the admin forgot to tick him (only in the worlds with "any
ticks"); he has neither a device nor a login record left (then by invitation). If every log known to the maker of the start names
him with the key he has, asking is a breach. "Asks twice" is allowed only if his own second device gave a newer login record in
between.

## Switches

`rule=value` on the command line. The first value is the rule of the specification, or, where it says **proposed**, the sentence that
should replace one there.

| Switch | Values |
|---|---|
| `numbers` | a number is the `time`, or one more than the last; `one more`: only one more than the device's own last |
| `start_rights` | people, keys and rights in a start: `own log`; `handed-in logs`: also from a longer log somebody handed in |
| `start_rows` | ticked in advance in a start: the `newest` valid copy; the `server`'s |
| `writers` | who may write is `checked` by the device's own knowledge; by the `server`'s log |
| `ask_whom` | somebody else's start: `my admin`; `the maker`: compare his fingerprint |
| `file_logins` | newer login records in the information file: `taken`; `not taken` |
| `shares` | printed shares open the login record `on the device`; `on the server`: not while it waits |
| `rights_shown` | the admin sees which folders a tick gives: `yes`; `no` |
| `pretick` | own private rows ticked in advance: `newer here`; `own`: all; `lacking`: only what the server lacks |
| `keep_creator` | a returned row keeps its creator: `yes`; `no` |
| `list_rows` | `all` that differs, except news; `unsent only` if the server knows the last commit |
| `unreadable` | an unsent edit on a row that does not open: `conflict`; `silent` |
| `old_copies` | `all` saved copies not looked through have a name; `one` |
| `save` | the copy is made `at switch`; `before download` |
| `download_older` | "download again" may take a log that does not continue the own one: `no`; `yes` |
| `own_earlier` | an edit made on one's own sent edit whose reply was lost: `follows`; `conflict` |
| `team_change_on` | a new-key block is made from the `last pull`; from the `server's rows`, also unseen ones |
| `no_admin_left` | the only admin has no device: `a member` starts and everybody asks the admin; `stuck` |
| `base` | a start continues `any` known log that names this person as admin; `own only` |
| `loss_proof` | what makes the server wait: `continuation`; `any record` it lacks |
| `own_copy` | in a start, the copy the admin's own device holds `counts` as valid; `by the new log`: the old sentence of section 3, step 4 |
| `folder_keys` | the server takes a login record only with every folder key of the one it replaces: `checked` (**proposed**); `as the record has them`: SPEC.md word for word |
| `more_keys` | of two login records with the same number, the one with more folder keys is the `newer` (**proposed**); they count as the `same record`: SPEC.md word for word; a key added gives the record a `new number`: then an old password can win |
| `late_numbers` | a number from the hour when the clock was ahead is `taken` (**proposed**); `refused`: SPEC.md word for word (G6) |
| `late_ticks` | a copy with such a number is `never` ticked in advance over another (**proposed**); `like others`: SPEC.md word for word |

Mistakes (`mistake=...`): no start number, no operator code, removal waits, queue of team changes, token of own commits only, no
token check, old own key deleted, writes while waiting, sealed when typed, newer information ignored, no file, no R8, conflict
stops a removal, old login wins, missing means deleted, envelopes not checked, the tree decides, the shared folder hangs in the
founder's folder, the request stays, login record alone (without the keys of the private folders), changed keys are not ticked.

## The lying server

It keeps every state it ever had and goes on from any of them at any moment. In one answer it can also: claim to know the device's
last commit, claim a loss (the admin believes it and makes a start), leave out a row, or show the rows of one state with the log
of another. In "liar, forged row" a removed person writes a row with a key she still has and the server takes it. It cannot sign.
"Nothing disappears" counts only what devices hold, because what a liar keeps is worth nothing. Way out: from the moment it stops
lying, on the state it then has.

## Left out

- Subfolders and the folder tree: by G7 a wrong tree can only show a row in the wrong place. The mistake "the tree decides"
  shows what happens if a program believes it.
- Names, fingerprints, certificates; members with changed programs beyond "forge", "seize" and "forged row".
- Joining another team with an old vault; sign-ins, links, AI switch, audit.
- Parts of a large change beyond "opened" and "finished"; the 24 hours of the code; no sign-in during a long removal.
- The hash of the whole state: a device whose rows differ although the last commit is the same simply pulls again.
- Attempts and time: "asked twice", "three tries"; a clock that is behind, or wrong a second time.
- A lying server together with a new private folder. A person who moves an item between private folders.
- `own_copy=by the new log` looks only at a copy that is also on the server, because a device's copy does not say who signed it.
- People: they remember their passwords (except in "forgotten password") and press what the sentence says. Wrong ticks are tried
  only in the worlds that say so.
