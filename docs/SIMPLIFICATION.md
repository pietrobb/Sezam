# The simplification in numbers

Sezam is being changed to a smaller set of rules: [`tests/model/RULES.md`](../tests/model/RULES.md). The model beside them tries every order of events, and `tests/model/replay.py` asks after each package whether the program follows them. What it does not do yet, and the package that brings it, is in [`tests/model/not_yet.json`](../tests/model/not_yet.json).

Each package fills in what it changed and leaves the rest. A number that got worse needs a sentence in the last column.

| | Before (3e68a17) | Now | Goal |
|---|---|---|---|
| Names under which the desktop keeps side notes | 110 | 110 | 1 |
| Kinds of stored operations and tables | 34 | 34 | falls |
| Waiting states of the desktop | 26 | 26 | 4 |
| Exceptions in "download again" | not counted | not counted | none besides RULES.md, section 11 |
| Clicks after a loss, for each other device | not limited | not limited | 1, checked by the replay |
| Stories the program passes, of the model's | 10 of 54, 2 of them without a step to tell | the same | all |
| Stories the program passes, of an ordinary day | 20 of 31 | 20 of 31 | all |
| Entries on the list "not yet" (stories and kinds of cuts) | 71 | 71 | 0 |
| Excuses in the judge of the random model ("because it waits") | about 20 | about 20 | 0 |
| Mutants whose subject the simplification takes away | 886 of 1,751 | 886 | 0 |
| Program lines | 125,844 | 125,844 | about 3,000 fewer by step 4 |
| Test lines | 189,642 | 189,642 | falls with step 5 |
| Document lines (`docs/*.md`) | 10,955 | 10,980 | under 6,000 |

Program lines: desktop 58,312, server 13,502, page 16,294, phone 27,328, core 10,408. Test lines: Python 167,411 without `tests/model/`, phone 22,231.

How they are counted: `git ls-files 'src/*.py' | xargs cat | wc -l`, and the same with `server/*.py`, `web/static/js/*.js` without `vendor/`, `mobile/lib/*.dart`, `core/src/*.rs`, `tests/*.py`, `mobile/*test*.dart`. The first three rows are the counters `stored_side_notes`, `stored_operations` and `waiting_states` of `scripts/metrics_ratchet.py`, which package 3.1 adds. The rows of stories come from `python tests/model/replay.py tell`.
