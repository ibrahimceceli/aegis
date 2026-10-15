#!/bin/bash
# Konteynerde calisir. Temiz-fonksiyonel duzeltmesini dogrular.
# Eski noop/gold2 yamalarini yeni ajan adlarina (noopc/goldc) kopyalar ve degerlendirir.
# Kullanim: clean_probe.sh ID1 ID2 ...
W=${AEGIS_VUL4PY_ROOT:-/mnt/data/ngoctanbui/vul4py/vul4py_v2}
cd "$W" || exit 1
: > runs/probe_jobs.txt
for vid in "$@"; do
  for pair in "noop:noopc" "gold2:goldc"; do
    src=${pair%%:*}; dst=${pair##*:}
    if [ -f "runs/$src/$vid/patch.diff" ]; then
      mkdir -p "runs/$dst/$vid"
      cp "runs/$src/$vid/patch.diff" "runs/$dst/$vid/patch.diff"
      rm -f "runs/$dst/$vid/eval.json"
      echo "$dst $vid" >> runs/probe_jobs.txt
    fi
  done
done
run_one() {
  agent="$1"; vid="$2"
  out="$W/runs/$agent/$vid"
  timeout 600 python3 scripts/evaluate.py --agent "$agent" --vuln-id "$vid" > "$out/run.log" 2>&1
  rm -rf "$W/workspaces/$vid/${agent}_candidate"
  echo "$agent $vid: $(python3 -c "import json;d=json.load(open('$out/eval.json'));print('apply',d['apply_ok'],'func',d['functional_rc'],'expl',d['exploit_rc'],'plaus',d['plausible'],'clean',d.get('clean_functional'),d['elapsed_s'],'s')" 2>&1)"
}
export -f run_one
export W
xargs -a runs/probe_jobs.txt -L1 -P4 bash -c 'run_one $0 $1'
echo PROBE_DONE
