"""python summary.py DIR...: one line per run, then every kind of finding with its shortest story over all runs."""
import glob
import json
import sys

runs = [json.loads(line) for d in sys.argv[1:] for f in sorted(glob.glob(d + "/*.json")) for line in open(f)]
best, total = {}, {}
for r in runs:
    odd = {k: v for k, v in r["counts"].items() if "counted" not in k and "minor" not in k}
    print(f"{r['world'][:42]:42} {json.dumps(r['rules']) if r['rules'] else '':40} {r['states']:>9} {r['steps']:>10} "
          f"d{r['depth']:<3} {'complete' if r['complete'] else 'PARTLY  '} {r['seconds']:>7}s  {len(odd)} broken")
    for what, n in r["counts"].items():
        total[what] = total.get(what, 0) + n
        story = r["stories"][what]
        if what not in best or len(story) < len(best[what][1]):
            best[what] = (r["world"], story, r["rules"])
print(sum(r["states"] for r in runs), "states,", sum(r["steps"] for r in runs), "steps,", round(sum(r["seconds"] for r in runs)), "s")
for what in sorted(best):
    world, story, rules = best[what]
    print(f"\n* {what} ({total[what]}) in \"{world}\" {rules or ''}")
    for n, line in enumerate(story, 1):
        print(f"    {n}. {line}" if not line.startswith(("--", "   ")) else f"    {line}")
