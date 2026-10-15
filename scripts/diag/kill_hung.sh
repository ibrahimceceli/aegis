#!/bin/bash
# Konteynerde calisir: takilan GHSA-vhmj-5q9r-mm9g testlerini 5 sn'de bir oldurur.
# Tarama bitene (vul4py.py scan sureci kalmayana) kadar ya da en fazla 10 dk calisir.
for i in $(seq 1 120); do
  pkill -9 -f '[G]HSA-vhmj-5q9r-mm9g/(fixed|vulnerable)/.venv/bin/(python|pytest)'
  pgrep -f 'vul4py.py --workspace-root .* scan' > /dev/null || exit 0
  sleep 5
done
