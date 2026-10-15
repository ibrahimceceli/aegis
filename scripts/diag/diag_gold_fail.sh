#!/bin/bash
# Konteynerde calisir. Gold adayi plausible cikmayan ornekler icin exploit/fonksiyonel log ozeti.
# Kullanim: diag_gold_fail.sh <agent> ID1 ID2 ...   (orn. v2_gold)
W=${AEGIS_VUL4PY_ROOT:-/mnt/data/ngoctanbui/vul4py/vul4py_v2}
AG="$1"; shift
for vid in "$@"; do
  echo "################ $vid"
  L="$W/workspaces/$vid/logs"
  echo "--- eval.log (son 12 satir)"
  tail -n 12 "$W/runs/$AG/$vid/eval.log" 2>/dev/null | cut -c1-200
  for kind in exploit functional; do
    f="$L/${kind}_${AG}_candidate.log"
    echo "--- $kind log: $f"
    [ -f "$f" ] || { echo "  yok"; continue; }
    head -n 3 "$f" | cut -c1-260
    grep -E "^(FAILED|ERROR) |passed|failed|error|Error" "$f" | tail -n 8 | cut -c1-220
  done
done
