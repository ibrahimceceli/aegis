#!/bin/bash
# Oracle gecerlilik kosusu, plan 6.3.1 is 4 ([K]). Konteynerde (aegis-prep), AEGIS kodunun
# kopyasinin kokunden cagrilir; once scripts/stage_oracle_validity.py kosmus olmali:
#   docker exec -w /tmp/aegis_ov aegis-prep bash scripts/run_oracle_validity_jobs.sh
#
# Asama A (ozgun oracle): $W/runs/ov_jobs_A.txt satirlari ("ajan vid") run_eval_jobs.sh
#   duzeninde: scripts/evaluate.py, CVE basina flock, timeout 600, 4 paralel; eval.json
#   yazilmadiysa yedek eval.json (apply_ok=null, "timeout" notu). Aday dizini silinir.
#   Ortak runs/jobs.txt'ye dokunulmaz.
# Asama B (5. adim): $W/runs/ov_jobs_B.tsv satirlari sirayla run_patch_variants.py ile
#   (--src $W/workspaces/<vid>/vulnerable). Kontrol yamasi oldugu icin --generation-id
#   verilmez. B, A sonucuna bakmadan her yamada kosar.
# Ciktilar $OV_OUT altinda (varsayilan /tmp/ov_out; bos ya da yok olmali):
#   A/<ajan>/<vid>/eval.json (+ eval.log, run.log)
#   B/<ajan>/<vid>/r<k>.json (+ r<k>.log)
#   jobs_A.txt, jobs_B.tsv (stage ciktisinin kopyasi), meta.tsv, code_sha256.txt,
#   timing.tsv (zaman damgalari yalniz burada), status.tsv (is basina rc)
# Sonunda "ALL_DONE hata=<n>"; basarili kosu hata=0 ve cikis 0, aksi halde cikis 1.
# AEGIS kopyasi git deposu degilse (git archive ile alindiysa) commit kimligi
# AEGIS_GIT_HEAD ile verilir (docker exec -e AEGIS_GIT_HEAD=<sha>); meta.tsv'ye yazilir.
# Geri alma (host): docker cp aegis-prep:/tmp/ov_out/. data/oracle_validity/raw/
set -u
set -o pipefail

W=${AEGIS_VUL4PY_ROOT:-/mnt/data/ngoctanbui/vul4py/vul4py_v2}
OUT=${OV_OUT:-/tmp/ov_out}
AEGIS=$PWD
JA="$W/runs/ov_jobs_A.txt"
JB="$W/runs/ov_jobs_B.tsv"
SM="$W/runs/ov_stage.tsv"
A_TIMEOUT=600
B_TIMEOUT=1800

[ -f scripts/run_patch_variants.py ] && [ -f scripts/stage_oracle_validity.py ] \
  || { echo "AEGIS kopyasinin kokunden calistir (scripts/run_patch_variants.py yok): $PWD"; exit 1; }
for f in "$JA" "$JB" "$SM"; do
  [ -f "$f" ] || { echo "yok: $f (once scripts/stage_oracle_validity.py)"; exit 1; }
done
[ -f "$W/scripts/evaluate.py" ] || { echo "oracle yok: $W/scripts/evaluate.py"; exit 1; }
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT")" ]; then
  echo "onceki cikti var: $OUT (sil ya da OV_OUT ver)"; exit 1
fi
mkdir -p "$OUT/A" "$OUT/B" || { echo "cikti dizini acilamadi: $OUT"; exit 1; }
cp "$JA" "$OUT/jobs_A.txt" && cp "$JB" "$OUT/jobs_B.tsv" || { echo "is listesi kopyalanamadi"; exit 1; }

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
sha_of() { if [ -f "$1" ]; then sha256sum "$1" | cut -d' ' -f1; else echo yok; fi; }

fail=0
printf 'asama\tajan\tvid\ttekrar\tbaslangic\tbitis\trc\n' > "$OUT/timing.tsv"
printf 'asama\tajan\tvid\ttekrar\trc\tdurum\n' > "$OUT/status.tsv"

# ---- meta: CRITERIA ve dizin sha'lari (stage), kod ve oracle sha'lari -------------------
find aegis scripts -type f \( -name '*.py' -o -name '*.sh' \) -not -path '*/__pycache__/*' \
  | LC_ALL=C sort | xargs -d '\n' sha256sum > "$OUT/code_sha256.txt" \
  || { echo "HATA: kod sha'lari yazilamadi"; fail=$((fail+1)); }
{
  printf 'anahtar\tdeger\n'
  cat "$SM"
  printf 'aegis_git_head\t%s\n' "${AEGIS_GIT_HEAD:-$(git -C "$AEGIS" rev-parse HEAD 2>/dev/null || echo yok)}"
  printf 'code_sha256_txt\t%s\n' "$(sha_of "$OUT/code_sha256.txt")"
  printf 'stage_sha256\t%s\n' "$(sha_of scripts/stage_oracle_validity.py)"
  printf 'run_sh_sha256\t%s\n' "$(sha_of scripts/run_oracle_validity_jobs.sh)"
  printf 'step5_sha256\t%s\n' "$(sha_of scripts/run_patch_variants.py)"
  printf 'vul4py_oracle_v2_patch_sha256\t%s\n' "$(sha_of patches/vul4py_oracle_v2.patch)"
  printf 'vul4py_evaluate_py_sha256\t%s\n' "$(sha_of "$W/scripts/evaluate.py")"
  printf 'jobs_A_sha256\t%s\n' "$(sha_of "$OUT/jobs_A.txt")"
  printf 'jobs_B_sha256\t%s\n' "$(sha_of "$OUT/jobs_B.tsv")"
  printf 'a_timeout_s\t%s\nb_timeout_s\t%s\n' "$A_TIMEOUT" "$B_TIMEOUT"
} > "$OUT/meta.tsv"
if grep -q $'\tyok$' "$OUT/meta.tsv"; then
  echo "UYARI: meta.tsv'de eksik deger:"; grep $'\tyok$' "$OUT/meta.tsv"
  grep -v '^aegis_git_head' "$OUT/meta.tsv" | grep -q $'\tyok$' && fail=$((fail+1))
fi

# ---- on denetim: yerlestirilen yamalar stage'deki sha ile ayni mi -----------------------
echo "== sha256 on denetimi (runs/ov_*/<vid>/patch.diff) =="
pre=0
while IFS=$'\t' read -r agent vid tur hunk k psha; do
  s=$(sha_of "$W/runs/$agent/$vid/patch.diff")
  if [ "$s" != "$psha" ]; then
    echo "HATA: $agent $vid patch.diff sha ${s:0:12} != ${psha:0:12}"; pre=$((pre+1))
  fi
done < <(tail -n +2 "$OUT/jobs_B.tsv" | LC_ALL=C sort -u -t $'\t' -k1,2)
if [ "$pre" -ne 0 ]; then
  echo "on denetim basarisiz ($pre); hicbir is kosulmadi"; echo "ALL_DONE hata=$((fail+pre))"; exit 1
fi

# ---- asama A: ozgun oracle -------------------------------------------------------------
echo "== asama A: $(wc -l < "$OUT/jobs_A.txt") is =="
run_a() {
  local agent="$1" vid="$2"
  local run="$W/runs/$agent/$vid" dst="$OUT/A/$agent/$vid"
  local t0 rc st
  mkdir -p "$dst"
  rm -f "$run/eval.json" "$run/eval.log"
  t0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  # Ayni CVE'nin isleri paralel kosmasin (run_eval_jobs.sh); zaman asimi kilit beklemeyi saymaz.
  ( cd "$W" && flock "$W/runs/.lock_$vid" timeout "$A_TIMEOUT" \
      python3 scripts/evaluate.py --agent "$agent" --vuln-id "$vid" ) > "$run/run.log" 2>&1 < /dev/null
  rc=$?
  st=ok
  if [ ! -f "$run/eval.json" ]; then
    printf '{"agent": "%s", "vuln_id": "%s", "apply_ok": null, "functional_rc": null, "exploit_rc": null, "plausible": false, "elapsed_s": %s, "clean_functional": true, "notes": "timeout: evaluate rc=%s (zaman asimi / cokme)"}\n' \
      "$agent" "$vid" "$A_TIMEOUT" "$rc" > "$run/eval.json"
    : > "$run/eval.log"
    st=yedek
  fi
  [ "$rc" -eq 0 ] || st="HATA_$st"
  rm -rf "$W/workspaces/$vid/${agent}_candidate"
  for f in eval.json eval.log run.log; do
    [ -f "$run/$f" ] && cp "$run/$f" "$dst/$f"
  done
  printf 'A\t%s\t%s\t1\t%s\t%s\t%s\n' "$agent" "$vid" "$t0" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$rc" >> "$OUT/timing.tsv"
  printf 'A\t%s\t%s\t1\t%s\t%s\n' "$agent" "$vid" "$rc" "$st" >> "$OUT/status.tsv"
  echo "A $agent $vid rc=$rc $st"
}
export -f run_a
export W OUT A_TIMEOUT
printf 'A\t-\t-\t-\t%s\t-\t-\n' "$(now)" >> "$OUT/timing.tsv"
xargs -a "$OUT/jobs_A.txt" -L1 -P4 bash -c 'run_a "$0" "$1"'
printf 'A\t-\t-\t-\t-\t%s\t-\n' "$(now)" >> "$OUT/timing.tsv"
n_a_jobs=$(wc -l < "$OUT/jobs_A.txt")
n_a_json=$(find "$OUT/A" -name eval.json -type f | wc -l)
n_a_bad=$(awk -F'\t' '$1=="A" && $6!="ok"' "$OUT/status.tsv" | wc -l)
echo "A: is $n_a_jobs, eval.json $n_a_json, hatali $n_a_bad"
fail=$((fail + n_a_bad))
[ "$n_a_json" -eq "$n_a_jobs" ] || { echo "HATA: A eval.json sayisi $n_a_json != $n_a_jobs"; fail=$((fail+1)); }

# ---- asama B: 5. adim (run_patch_variants.py okur; --generation-id yok) ------------------
n_b_jobs=$(($(wc -l < "$OUT/jobs_B.tsv") - 1))
echo "== asama B: $n_b_jobs is =="
printf 'B\t-\t-\t-\t%s\t-\t-\n' "$(now)" >> "$OUT/timing.tsv"
while IFS=$'\t' read -r agent vid tur hunk k psha; do
  patch="$W/runs/$agent/$vid/patch.diff"
  dst="$OUT/B/$agent/$vid"
  mkdir -p "$dst"
  t0=$(now)
  if [ ! -d "$W/workspaces/$vid/vulnerable" ]; then
    echo "B $agent $vid r$k HATA: $W/workspaces/$vid/vulnerable yok"
    printf 'B\t%s\t%s\t%s\t-\tHATA_agac\n' "$agent" "$vid" "$k" >> "$OUT/status.tsv"
    fail=$((fail+1)); continue
  fi
  s=$(sha_of "$patch")
  if [ "$s" != "$psha" ]; then
    echo "B $agent $vid r$k HATA: patch.diff sha ${s:0:12} != ${psha:0:12}"
    printf 'B\t%s\t%s\t%s\t-\tHATA_sha\n' "$agent" "$vid" "$k" >> "$OUT/status.tsv"
    fail=$((fail+1)); continue
  fi
  timeout "$B_TIMEOUT" python3 scripts/run_patch_variants.py \
    --src "$W/workspaces/$vid/vulnerable" \
    --patch "$patch" \
    --cve "$vid" \
    --out "$dst/r$k.json" > "$dst/r$k.log" 2>&1 < /dev/null
  rc=$?
  if [ "$rc" -ne 0 ] || [ ! -s "$dst/r$k.json" ]; then st=HATA; fail=$((fail+1)); else st=ok; fi
  printf 'B\t%s\t%s\t%s\t%s\t%s\t%s\n' "$agent" "$vid" "$k" "$t0" "$(now)" "$rc" >> "$OUT/timing.tsv"
  printf 'B\t%s\t%s\t%s\t%s\t%s\n' "$agent" "$vid" "$k" "$rc" "$st" >> "$OUT/status.tsv"
  echo "B $agent $vid r$k rc=$rc $st $(tail -n 1 "$dst/r$k.log")"
done < <(tail -n +2 "$OUT/jobs_B.tsv")
printf 'B\t-\t-\t-\t-\t%s\t-\n' "$(now)" >> "$OUT/timing.tsv"
n_b_json=$(find "$OUT/B" -name 'r*.json' -type f | wc -l)
echo "B: is $n_b_jobs, json $n_b_json"
[ "$n_b_json" -eq "$n_b_jobs" ] || { echo "HATA: B json sayisi $n_b_json != $n_b_jobs"; fail=$((fail+1)); }

# ---- variant_set: B ciktilarindan (hepsi ayni olmali) -----------------------------------
vs=$(find "$OUT/B" -name 'r*.json' -type f -print0 | LC_ALL=C sort -z \
  | xargs -0 -r python3 -c 'import json,sys; print("\n".join(sorted({str(json.load(open(p, encoding="utf-8")).get("variant_set")) for p in sys.argv[1:]})))')
n_vs=$(printf '%s' "$vs" | grep -c . || true)
if [ "$n_vs" -eq 1 ]; then
  printf 'variant_set\t%s\n' "$vs" >> "$OUT/meta.tsv"
else
  echo "HATA: variant_set tek deger degil ($n_vs): $vs"
  printf 'variant_set\t%s\n' "$(printf '%s' "$vs" | tr '\n' ',')" >> "$OUT/meta.tsv"
  fail=$((fail+1))
fi
echo "ALL_DONE hata=$fail"
[ "$fail" -eq 0 ]
