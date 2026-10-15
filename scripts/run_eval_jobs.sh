#!/bin/bash
# Konteynerde calisir. runs/jobs.txt satirlarini ("agent vuln_id") 4 paralel degerlendirir.
# Her is en fazla 600 sn; asarsa eval.json'a "timeout" notuyla yazilir.
# Yedek eval.json'da apply_ok=null: yamanin uygulanip uygulanmadigi bilinmiyor (ingest -> fail_timeout).
# Bitince aday dizini silinir (disk dolmasin).
W=${AEGIS_VUL4PY_ROOT:-/mnt/data/ngoctanbui/vul4py/vul4py_v2}
cd "$W" || exit 1

run_one() {
  agent="$1"; vid="$2"
  out="$W/runs/$agent/$vid"
  # Ayni CVE'nin isleri paralel kosmasin: ortak fixed/ dizininde 'pip install -e .' yarisi
  # exploit_rc=None uretiyordu. CVE basina kilit; zaman asimi kilit beklemeyi saymaz.
  flock "$W/runs/.lock_$vid" timeout 600 python3 scripts/evaluate.py --agent "$agent" --vuln-id "$vid" > "$out/run.log" 2>&1
  rc=$?
  if [ ! -f "$out/eval.json" ]; then
    printf '{"agent": "%s", "vuln_id": "%s", "apply_ok": null, "functional_rc": null, "exploit_rc": null, "plausible": false, "elapsed_s": 600, "clean_functional": true, "notes": "timeout: evaluate rc=%s (zaman asimi / cokme)"}\n' "$agent" "$vid" "$rc" > "$out/eval.json"
    : > "$out/eval.log"
  fi
  rm -rf "$W/workspaces/$vid/${agent}_candidate"
  echo "$agent $vid rc=$rc"
}
export -f run_one
export W
xargs -a "$W/runs/jobs.txt" -L1 -P4 bash -c 'run_one $0 $1'
echo "ALL_DONE"
