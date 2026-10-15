#!/bin/bash
# Konteynerde calisir. Kontrol yamalarini (noop = zararsiz yorum satiri, gold2 = referans duzeltme)
# v2 ajan adlarina kopyalar ve runs/jobs.txt dosyasina EKLER.
# Kullanim: stage_controls.sh <id_listesi_dosyasi> [prefix]
# Not: gold2 yok ise "MISSING" yazar (controls.py once calistirilmali).
W=${AEGIS_VUL4PY_ROOT:-/mnt/data/ngoctanbui/vul4py/vul4py_v2}
IDS="$1"
PREFIX="${2:-v2_}"
cd "$W/runs" || exit 1
n=0
for vid in $(cat "$IDS"); do
  for pair in "noop:${PREFIX}noop" "gold2:${PREFIX}gold"; do
    src=${pair%%:*}; dst=${pair##*:}
    if [ -f "$src/$vid/patch.diff" ]; then
      mkdir -p "$dst/$vid"
      cp "$src/$vid/patch.diff" "$dst/$vid/patch.diff"
      rm -f "$dst/$vid/eval.json"
      echo "$dst $vid" >> jobs.txt
      n=$((n+1))
    else
      echo "MISSING $src $vid"
    fi
  done
done
echo "kontrol isleri eklendi: $n"
