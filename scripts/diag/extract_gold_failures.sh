#!/bin/bash
# Konteynerde calisir. Gold (referans duzeltme) adayinin fonksiyonel kosusunda BASARISIZ olan
# test kimliklerini cikarir (pytest kisa ozet satirlari: "FAILED <nodeid> - ...").
# Kullanim: extract_gold_failures.sh <agent> ID1 ID2 ...   (orn. v2_gold)
W=${AEGIS_VUL4PY_ROOT:-/mnt/data/ngoctanbui/vul4py/vul4py_v2}
AG="$1"; shift
for vid in "$@"; do
  f="$W/workspaces/$vid/logs/functional_${AG}_candidate.log"
  echo "=== $vid"
  if [ ! -f "$f" ]; then echo "  log yok"; continue; fi
  grep -E "^(FAILED|ERROR) " "$f" | sed -E 's/^(FAILED|ERROR) //; s/ - .*$//' | sort -u | sed 's/^/  /'
  grep -E "^\\$ " "$f" | head -n 1 | cut -c1-200 | sed 's/^/  CMD: /'
done
