#!/bin/bash
# Konteynerde calisir. runs/jobs.txt'yi yalnizca verilen CVE'lerin v2_* islerine indirger
# (onceki liste runs/jobs_full_v2.txt olarak saklanir) ve eski eval.json dosyalarini siler.
# Kullanim: stage_rerun.sh ID1 ID2 ...
W=${AEGIS_VUL4PY_ROOT:-/mnt/data/ngoctanbui/vul4py/vul4py_v2}
cd "$W/runs" || exit 1
[ -f jobs_full_v2.txt ] || cp jobs.txt jobs_full_v2.txt
: > jobs.txt
for vid in "$@"; do
  grep -E "^v2_[^ ]+ $vid\$" jobs_full_v2.txt >> jobs.txt
done
while read -r agent vid; do rm -f "$agent/$vid/eval.json" "$agent/$vid/eval.log"; done < jobs.txt
echo "yeniden kosulacak is: $(grep -c . jobs.txt)"
cut -d' ' -f1 jobs.txt | sort | uniq -c
