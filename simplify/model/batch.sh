#!/bin/bash
# usage: batch.sh OUTDIR "run arguments" "run arguments" ...   two at a time, low priority
out=$1; shift; mkdir -p $out
source /tmp/claude-0/s/307991339862/scratchpad/venv13/bin/activate
cd "$(dirname "$0")"
one() { name=$(echo "$2" | tr -c "a-zA-Z0-9\n" "_"); IFS=";" read -ra parts <<< "$2"; nice -n 10 python run.py "${parts[@]}" out=$1/$name.json > $1/$name.log 2>&1; }
export -f one
printf '%s\n' "$@" | xargs -d "\n" -P 2 -I{} bash -c 'one "$0" "$1"' "$out" {}
