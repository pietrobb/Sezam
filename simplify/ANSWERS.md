# Answers to the two attacks and to the first model

27 December 2026. One line for each point of `attack-honest.md`, `attack-hostile.md` and the first MODEL.md. I checked every fatal point against the text and, where it speaks of today's program, against the code. **All 8 are real.** "Model" = the new model shows the story with the old rule and none with the new one. G1 to G8 are the ground rules of SPEC.md; [Q..] its questions.

## Fatal points, honest failures

| Point | Answer |
|---|---|
| 1. A start gives a member items that were taken out before the folder was shared | **Closed** by "the newest valid copy is ticked, 'deleted' and 'moved out' are versions like any other" (G6). Not by "a right only if both logs give it": that would take rights away after every restore. Model: "taken out, then shared". [Q3] |
| 2. Shared folders hang in somebody's private folder; a start can be impossible | **Closed** by G7: shared folders at the top, nobody checks the tree. Real in the code (`routers/sync.py`, "parent deleted"). Model: "handover, private folder". [Q1] |
| 3. Printed shares cannot be used while the server waits | **Closed:** they open the login record on the device itself; the new password goes out with the start. Model: "forgotten password" |
| 4. OK or "Tick all" puts old passwords over new ones | **Closed** by G6: ticked is only what is newer here. Model: "private edits" with the two old rules. [Q2] |

## Fatal points, hostile people

| Point | Answer |
|---|---|
| 1. A member becomes admin and every check succeeds | **Closed:** only the admin *my* log names can confirm somebody else's start. Model: "a member seizes the role". [Q11] |
| 2. The admin signs what a removed member wrote | **Closed** as far as anybody can know: a row whose writer may not write there by the log being signed is not ticked (G3, G4). *Stays:* if the admin's device already took the row while the old list was running, it counts as an ordinary edit by a member of that time. Model: "liar, forged row" |
| 3. The admin ticks a name the server chose, and rights he does not see | **Closed:** signed names [Q5]; every tick shows folders with "reads" or "writes"; rights only from the own log (G5). Model: "lower right", "former admin forges a right" |
| 4. A text gets new readers and nobody said so | **Closed** by G7: an edit goes out only under the key of the area it was typed in; sharing makes new rows. Model: "two folders", "private folder shared" |

## Gaps, honest failures

| Gap | Answer |
|---|---|
| 1. Only the creator may edit | **Closed:** a returned row keeps its creator; this refusal counts as "no right". Model: "items with a creator" |
| 2. G3 against G4 | **Closed:** G4 now names the exception to G3 itself |
| 3. A subfolder with its own key | **Closed** by G7: a folder with its own key is an area of its own and stands at the top |
| 4. Which program can do what | **Closed:** short table in section 2; no start from a device that keeps no rows. The table must be completed before package 3 |
| 5. New item in a folder somebody deleted | **Closed:** "right or folder gone" is one case; a missing folder no longer blocks (G7) |
| 6. A team change needs the last commit | **Closed:** the block is made from the last pull; only a changed row *in those folders* sends the device back |
| 7. Two presses of "Remove" | **Closed:** "Already done"; the list is computed again after each pull |
| 8. Download again on a slow phone | **Closed:** it goes on where it stopped |
| 9. Rights of people not ticked | **Closed:** "Admit" shows the former rights, not ticked; the log still knows them (G8) |
| 10. AI access | **Closed:** each device switches it off itself. Real in the code (`mcp/remote_policy.py`). [Q10] |
| 11. After a handover | **Closed:** the new admin is asked to print shares |
| Lost: settings, fingerprints, AI limits | **Question** [Q6]: what exists only on this device stays |
| Lost: older versions of items | **Question** [Q6], same rule |
| Lost: a removal works at once | **Question** [Q14]: no sign-in while the upload is open |

## Gaps, hostile people

| Gap | Answer |
|---|---|
| 1. "New keys" does not ask for the password | **Closed:** proof of the current password; one rule for all login records |
| 2. Anybody can block a start | **Closed:** only valid logs with a known first record and no number later than tomorrow count; only news about a *ticked* person stops the finish |
| 3. "Refused" is only the server's word | **Closed:** every signature gets a new number (G6); the text says "The server says: not done" |
| 4. A new opening deletes uploaded parts | **Closed:** only the log's admin or the code opens |
| 5. The operator's code | **Closed:** long and random; `new-start` sets the database aside first |
| 6. Who can write beside the backups | **Closed for forging:** the screen goes by signed records, and an invented login record opens for nobody. **Stays:** he can cut lines off or shut people out until their device comes, as somebody who can overwrite the backups can |
| 7. A start forgets replaced keys | **Closed** by G8: the log goes on, so it still knows them |
| 8. Former admin after a disk image put back without the command | **Stays, said** in section 3 and for the manual |

## The last check (check.md)

| Point | Answer |
|---|---|
| New and fatal: private items that open for nobody after a changed password and a restore | **Closed:** the login record includes the keys of the person's private folders; one piece everywhere (section 0) |
| Section 3, step 4 too wide | **Closed:** the copy this device already holds counts |
| A wrong clock locks | **Closed:** one more than the last number is always taken (G6) |
| New keys, then a loss | **Said** in the table of section 3 and in MODEL.md: he asks to be admitted |
| Names at the upgrade | **Said** in section 4: compare once |
| A cut upload after a restart | **Closed:** it begins again (section 5) |
| Plan differences not asked | **[Q17], [Q18]**; two more are named at the head of section 9 |
| A row keeps its number | **Said** in section 4: server and core must change |

## The first model: 18 places

| Place | Answer |
|---|---|
| 1. Order of the state table | **Closed:** a newer start is looked at first; written into the table |
| 2. A device refuses to make the start | **Closed:** it warns and does not refuse (G5) |
| 3. "The admin's own log" | **Closed:** a signed handover proves the admin, wherever it comes from. The new model needed one step more: any known log, not only one that continues his own |
| 4. "Not changed since this start" | **Closed:** the sentence is gone; higher number (G6) |
| 5. Unsent edits only | **Closed:** the list shows every difference except mere news |
| 6. Own private rows are ticked | **Closed** by "newer here" [Q2] |
| 7. Download again from Settings | **Closed:** only if the server's log continues mine |
| 8. Name of the saved copy | **Closed:** all copies not looked through stay |
| 9. When is the copy made | **Closed:** at the switch |
| 10. Newer login record on a waiting server | **Closed:** first line after "New" |
| 11. "The login record differs" | **Closed** by G8: the first-record hash never changes any more |
| 12. An old record is held back | **Closed:** nothing is held back; the information file has the newest record [Q4] |
| 13. Admission with an older login record | **Closed:** a new login record ends an open request, so nobody is admitted with an older one |
| 14. "A record or a start it lacks" | **Closed:** only a continuation or a higher start by the present admin |
| 15. Team change from a device that is behind | **Closed:** the block is made from what the device pulled |
| 16. An edit on a row that does not open | **Closed:** ordinary conflict (G4) |
| 17. The file after a start | **Closed:** it only grows; one rule for login records |
| 18. Start by a former admin | **Closed:** the screen sends everybody to *his own* admin |
| Smaller choices (own edit is no conflict; anybody hands in; the maker accepts his own start; lower number means lost data; numbers above all known) | All five are now in the text |

## The first model: 5 questions

| Question | Answer |
|---|---|
| 1. Start although another log says the device is behind | **Yes**, but nothing except "who is admin" is taken from a foreign log |
| 2. The only admin has no device left | **Question** [Q11], with the change of hostile point 1 |
| 3. Own private items not ticked | Replaced by "newer here" [Q2] |
| 4. The code opens the admin's older record | **No longer needed** [Q4] |
| 5. A lying server and promise 2 | **Question** [Q16] |

## Found by the new model, not by anybody before

| Story | Answer |
|---|---|
| A start sends the admin's unsent edit over a text he never saw | Unsent edits are not part of a start; they come in his own list |
| After a start by a former admin, two logs name each other's owner and nobody may start | See place 3 |
| The role goes to somebody whose login record the server lost; his device is gone too | A handover needs a login record of the new admin on the server |
| A disk image with a half-made start brings the admin's old password back | A start obeys the one rule for login records |
| A start by a member who took the role wipes what the information file knew | The file only grows; a log with another first record stands beside |
| Boris's phone, still with the old password, asks to be admitted; his laptop then gives the server the newer password; Anna admits, and the old password is back | A login record the server takes ends an open request of that person. This replaces two conditions of "Ask" and "Admit" |
| The server comes back empty twice, and the log of the last start is unknown to its own maker | A log counts as known also if I signed its first record |
