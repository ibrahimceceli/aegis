#!/bin/bash
# Konteynerde calisir. Verilen ajan icin fonksiyonel kosu loglarindaki FAILED/ERROR satirlarini gosterir.
# Kullanim: diag_func_fail.sh <agent> ID1 ID2 ...
W=${AEGIS_VUL4PY_ROOT:-/mnt/data/ngoctanbui/vul4py/vul4py_v2}
AG="$1"; shift
for vid in "$@"; do
  echo "=== $vid"
  f="$W/workspaces/$vid/logs/functional_${AG}_candidate.log"
  if [ -f "$f" ]; then
    grep -E "^(FAILED|ERROR) |passed|failed|error" "$f" | tail -n 12
  else
    echo "  log yok: $f"
  fi
done
