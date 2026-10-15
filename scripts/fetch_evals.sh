#!/bin/bash
# Konteynerde calisir. runs/<prefix>*/**/eval.json + eval.log dosyalarini /tmp/evals_out altinda toplar.
# Kullanim: fetch_evals.sh <prefix>   (orn. v2_)
W=${AEGIS_VUL4PY_ROOT:-/mnt/data/ngoctanbui/vul4py/vul4py_v2}
PREFIX="${1:?prefix gerekli}"
rm -rf /tmp/evals_out && mkdir -p /tmp/evals_out
cd "$W/runs" || exit 1
for d in ${PREFIX}*; do
  [ -d "$d" ] || continue
  for v in "$d"/*/; do
    v=${v%/}
    [ -f "$v/eval.json" ] || continue
    mkdir -p "/tmp/evals_out/$v"
    cp "$v/eval.json" "/tmp/evals_out/$v/eval.json"
    [ -f "$v/eval.log" ] && cp "$v/eval.log" "/tmp/evals_out/$v/eval.log"
  done
done
echo "toplandi: $(ls -d /tmp/evals_out/*/* | wc -l)"
