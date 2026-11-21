#!/bin/bash
# Oracle gecerlilik kosusu, plan 6.3.1 is 4 ([K]). Konteynerde (aegis-prep), AEGIS kodunun
# kopyasinin kokunden cagrilir; once scripts/stage_oracle_validity.py kosmus olmali:
#   docker exec -w /tmp/aegis_ov aegis-prep bash scripts/run_oracle_validity_jobs.sh
#
# Asama A (ozgun oracle): $W/runs/ov_jobs_A.txt satirlari ("ajan vid") run_eval_jobs.sh
#   duzeninde: scripts/evaluate.py, CVE basina flock, timeout 600 (-k 30), 4 paralel;
#   eval.json yazilmadiysa yedek eval.json (apply_ok=null; notu rc 124 ise "timeout",
#   degilse "cokme rc=<n>"). Aday dizini silinir. Ortak runs/jobs.txt'ye dokunulmaz.
# Asama B (5. adim): $W/runs/ov_jobs_B.tsv satirlari sirayla run_patch_variants.py ile
#   (--src $W/workspaces/<vid>/vulnerable). Kontrol yamasi oldugu icin --generation-id
#   verilmez. B, A sonucuna bakmadan her yamada kosar. Her r<k>.json
#   stage_oracle_validity.py --classify-b ile siniflanir:
#     ok          sayilmaz
#     infra       her turde altyapi hatasi (infra= sayaci)
#     apply_fail  gold/noop'ta hata; sahte/eksik'te hata degil, ayri sayilir
#     bozuk, rc!=0, zaman asimi, sha uyusmazligi: hata
# Ciktilar $OV_OUT altinda (varsayilan /tmp/ov_out; bos ya da yok olmali):
#   A/<ajan>/<vid>/eval.json (+ eval.log, run.log)
#   B/<ajan>/<vid>/r<k>.json (+ r<k>.log)
#   jobs_A.txt, jobs_B.tsv (stage ciktisinin kopyasi), meta.tsv, code_sha256.txt,
#   timing.tsv (zaman damgalari yalniz burada), status.tsv (is basina rc ve sinif)
# Sonunda "ALL_DONE hata=<n> infra=<m> apply_fail_sahte_eksik=<k>"; hata ya da infra
# sifirdan buyukse cikis 1. CRITERIA.md'nin sha'si basta ve sonda ov_stage.tsv'deki
# degerle karsilastirilir; basta farkliysa hicbir is kosulmaz (cikis 1).
# AEGIS kopyasi git deposu degilse (git archive ile alindiysa) commit kimligi
# AEGIS_GIT_HEAD ile verilir (40 haneli kucuk harf hex; degilse cikis 1). Kimlik
# belirlenemezse ya da .git varken rev-parse HEAD'den farkliysa hicbir is kosulmaz (cikis 1).
# OV_A_TIMEOUT / OV_B_TIMEOUT (sn) yalniz testler icindir; varsayilan 600 / 1800. Farkliysa
# basta UYARI yazilir ve meta.tsv'de timeout_override=1 olur.
# Geri alma (host): docker cp aegis-prep:/tmp/ov_out/. data/oracle_validity/raw/
set -u
set -o pipefail

W=${AEGIS_VUL4PY_ROOT:-/mnt/data/ngoctanbui/vul4py/vul4py_v2}
OUT=${OV_OUT:-/tmp/ov_out}
AEGIS=$PWD
JA="$W/runs/ov_jobs_A.txt"
JB="$W/runs/ov_jobs_B.tsv"
SM="$W/runs/ov_stage.tsv"
CRIT="data/oracle_validity/CRITERIA.md"
A_TIMEOUT=${OV_A_TIMEOUT:-600}
B_TIMEOUT=${OV_B_TIMEOUT:-1800}
KILL_AFTER=30

die() { echo "$*"; exit 1; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
sha_of() { if [ -f "$1" ]; then sha256sum "$1" | cut -d' ' -f1; else echo yok; fi; }
stage_val() { awk -F'\t' -v k="$1" '$1==k {print $2}' "$SM"; }

[[ "$A_TIMEOUT" =~ ^[1-9][0-9]*$ ]] || die "OV_A_TIMEOUT pozitif tamsayi degil: $A_TIMEOUT"
[[ "$B_TIMEOUT" =~ ^[1-9][0-9]*$ ]] || die "OV_B_TIMEOUT pozitif tamsayi degil: $B_TIMEOUT"
if [ -n "${AEGIS_GIT_HEAD:-}" ] && ! [[ "$AEGIS_GIT_HEAD" =~ ^[0-9a-f]{40}$ ]]; then
  die "AEGIS_GIT_HEAD 40 haneli kucuk harf hex degil: $AEGIS_GIT_HEAD"
fi
# Commit kimligi: kopya git deposuysa rev-parse; AEGIS_GIT_HEAD verildiyse onunla ayni olmali.
GIT_REAL=""
if [ -e "$AEGIS/.git" ]; then
  GIT_REAL=$(git -C "$AEGIS" rev-parse HEAD 2>/dev/null) || GIT_REAL=""
fi
if [ -n "${AEGIS_GIT_HEAD:-}" ]; then
  if [ -n "$GIT_REAL" ] && [ "$GIT_REAL" != "$AEGIS_GIT_HEAD" ]; then
    die "AEGIS_GIT_HEAD ${AEGIS_GIT_HEAD:0:12} != git rev-parse HEAD ${GIT_REAL:0:12}"
  fi
  GIT_HEAD=$AEGIS_GIT_HEAD
elif [[ "$GIT_REAL" =~ ^[0-9a-f]{40}$ ]]; then
  GIT_HEAD=$GIT_REAL
else
  die "commit kimligi belirlenemedi (git deposu degil): AEGIS_GIT_HEAD ver"
fi
TIMEOUT_OVERRIDE=0
if [ "$A_TIMEOUT" != 600 ] || [ "$B_TIMEOUT" != 1800 ]; then
  TIMEOUT_OVERRIDE=1
  echo "UYARI: zaman asimi varsayilandan farkli (A $A_TIMEOUT sn, B $B_TIMEOUT sn); yalniz testler icin"
fi
[ -f scripts/run_patch_variants.py ] && [ -f scripts/stage_oracle_validity.py ] \
  || die "AEGIS kopyasinin kokunden calistir (scripts/run_patch_variants.py yok): $PWD"
for f in "$JA" "$JB" "$SM"; do
  [ -f "$f" ] || die "yok: $f (once scripts/stage_oracle_validity.py)"
done
[ -f "$W/scripts/evaluate.py" ] || die "oracle yok: $W/scripts/evaluate.py"

# ---- CRITERIA.md: stage'de denetlenen dosyayla ayni mi (basta) ---------------------------
CRIT_STAGE=$(stage_val criteria_sha256)
[[ "$CRIT_STAGE" =~ ^[0-9a-f]{64}$ ]] || die "ov_stage.tsv'de criteria_sha256 yok ya da bicimsiz"
CRIT_NOW=$(sha_of "$CRIT")
[ "$CRIT_NOW" = "$CRIT_STAGE" ] \
  || die "CRITERIA.md sha ${CRIT_NOW:0:12} != stage ${CRIT_STAGE:0:12}; hicbir is kosulmadi"

if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT")" ]; then
  die "onceki cikti var: $OUT (sil ya da OV_OUT ver)"
fi
mkdir -p "$OUT/A" "$OUT/B" || die "cikti dizini acilamadi: $OUT"
cp -P "$JA" "$OUT/jobs_A.txt" && cp -P "$JB" "$OUT/jobs_B.tsv" || die "is listesi kopyalanamadi"

fail=0
n_infra=0
n_af_se=0
printf 'asama\tajan\tvid\ttekrar\tbaslangic\tbitis\trc\n' > "$OUT/timing.tsv"
printf 'asama\tajan\tvid\ttur\ttekrar\trc\tdurum\tsinif\tapply_ok\tn_infra\tpgs\tneden\n' > "$OUT/status.tsv"

# ---- meta: CRITERIA ve dizin sha'lari (stage), kod ve oracle sha'lari -------------------
find aegis scripts -type f \( -name '*.py' -o -name '*.sh' \) -not -path '*/__pycache__/*' \
  | LC_ALL=C sort | xargs -r -d '\n' sha256sum > "$OUT/code_sha256.txt"
rc=$?
if [ "$rc" -ne 0 ] || [ ! -s "$OUT/code_sha256.txt" ]; then
  echo "HATA: code_sha256.txt yazilamadi ya da bos (rc=$rc)"; fail=$((fail+1))
fi
{
  printf 'anahtar\tdeger\n'
  cat "$SM"
  printf 'aegis_git_head\t%s\n' "$GIT_HEAD"
  printf 'code_sha256_txt\t%s\n' "$(sha_of "$OUT/code_sha256.txt")"
  printf 'stage_sha256\t%s\n' "$(sha_of scripts/stage_oracle_validity.py)"
  printf 'run_sh_sha256\t%s\n' "$(sha_of scripts/run_oracle_validity_jobs.sh)"
  printf 'step5_sha256\t%s\n' "$(sha_of scripts/run_patch_variants.py)"
  printf 'vul4py_oracle_v2_patch_sha256\t%s\n' "$(sha_of patches/vul4py_oracle_v2.patch)"
  printf 'vul4py_evaluate_py_sha256\t%s\n' "$(sha_of "$W/scripts/evaluate.py")"
  printf 'jobs_A_sha256\t%s\n' "$(sha_of "$OUT/jobs_A.txt")"
  printf 'jobs_B_sha256\t%s\n' "$(sha_of "$OUT/jobs_B.tsv")"
  printf 'a_timeout_s\t%s\nb_timeout_s\t%s\nkill_after_s\t%s\n' "$A_TIMEOUT" "$B_TIMEOUT" "$KILL_AFTER"
  printf 'timeout_override\t%s\n' "$TIMEOUT_OVERRIDE"
} > "$OUT/meta.tsv" || { echo "HATA: meta.tsv yazilamadi"; fail=$((fail+1)); }
if grep -q $'\tyok$' "$OUT/meta.tsv"; then
  echo "HATA: meta.tsv'de eksik deger:"; grep $'\tyok$' "$OUT/meta.tsv"
  fail=$((fail+1))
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
  echo "on denetim basarisiz ($pre); hicbir is kosulmadi"
  echo "ALL_DONE hata=$((fail+pre)) infra=0 apply_fail_sahte_eksik=0"; exit 1
fi

# ---- asama A: ozgun oracle -------------------------------------------------------------
echo "== asama A: $(wc -l < "$OUT/jobs_A.txt") is =="
run_a() {
  local agent="$1" vid="$2"
  local run="$W/runs/$agent/$vid" dst="$OUT/A/$agent/$vid"
  local t0 rc st note tur f bad=""
  tur=${agent#ov_}; tur=${tur%%_*}
  mkdir -p "$dst" || bad="${bad}mkdir_"
  rm -f "$run/eval.json" "$run/eval.log" || bad="${bad}rm_"
  t0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  # Ayni CVE'nin isleri paralel kosmasin (run_eval_jobs.sh); zaman asimi kilit beklemeyi saymaz.
  ( cd "$W" && flock "$W/runs/.lock_$vid" timeout -k "$KILL_AFTER" "$A_TIMEOUT" \
      python3 scripts/evaluate.py --agent "$agent" --vuln-id "$vid" ) > "$run/run.log" 2>&1 < /dev/null
  rc=$?
  st=ok
  if [ ! -f "$run/eval.json" ]; then
    if [ "$rc" -eq 124 ]; then note="timeout: evaluate rc=124 (zaman asimi)"; st=yedek_timeout
    else note="cokme rc=$rc: evaluate eval.json yazmadi"; st=yedek_cokme; fi
    printf '{"agent": "%s", "vuln_id": "%s", "apply_ok": null, "functional_rc": null, "exploit_rc": null, "plausible": false, "elapsed_s": %s, "clean_functional": true, "notes": "%s"}\n' \
      "$agent" "$vid" "$A_TIMEOUT" "$note" > "$run/eval.json"
    : > "$run/eval.log"
  fi
  rm -rf "$W/workspaces/$vid/${agent}_candidate" || bad="${bad}rm_"
  for f in eval.json eval.log run.log; do
    if [ -f "$run/$f" ]; then cp -P "$run/$f" "$dst/$f" || bad="${bad}cp_"; fi
  done
  # rc!=0 ya da yardimci adim hatasi: HATA_<adimlar><durum> (ok sayilmaz)
  if [ "$rc" -ne 0 ] || [ -n "$bad" ]; then st="HATA_${bad}${st}"; fi
  printf 'A\t%s\t%s\t1\t%s\t%s\t%s\n' "$agent" "$vid" "$t0" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$rc" >> "$OUT/timing.tsv"
  printf 'A\t%s\t%s\t%s\t1\t%s\t%s\t-\t-\t-\t-\t-\n' "$agent" "$vid" "$tur" "$rc" "$st" >> "$OUT/status.tsv"
  echo "A $agent $vid rc=$rc $st"
  return 0
}
export -f run_a
export W OUT A_TIMEOUT KILL_AFTER
printf 'A\t-\t-\t-\t%s\t-\t-\n' "$(now)" >> "$OUT/timing.tsv"
xargs -a "$OUT/jobs_A.txt" -L1 -P4 bash -c 'run_a "$0" "$1"'
rc=$?
[ "$rc" -eq 0 ] || { echo "HATA: asama A xargs rc=$rc"; fail=$((fail+1)); }
printf 'A\t-\t-\t-\t-\t%s\t-\n' "$(now)" >> "$OUT/timing.tsv"
n_a_jobs=$(wc -l < "$OUT/jobs_A.txt")
n_a_json=$(find "$OUT/A" -name eval.json -type f | wc -l)
n_a_bad=$(awk -F'\t' '$1=="A" && $7!="ok"' "$OUT/status.tsv" | wc -l)
n_a_rows=$(awk -F'\t' '$1=="A"' "$OUT/status.tsv" | wc -l)
echo "A: is $n_a_jobs, eval.json $n_a_json, hatali $n_a_bad"
fail=$((fail + n_a_bad))
[ "$n_a_json" -eq "$n_a_jobs" ] || { echo "HATA: A eval.json sayisi $n_a_json != $n_a_jobs"; fail=$((fail+1)); }
[ "$n_a_rows" -eq "$n_a_jobs" ] || { echo "HATA: A durum satiri $n_a_rows != $n_a_jobs"; fail=$((fail+1)); }

# ---- asama B: 5. adim (run_patch_variants.py okur; --generation-id yok) ------------------
n_b_jobs=$(($(wc -l < "$OUT/jobs_B.tsv") - 1))
echo "== asama B: $n_b_jobs is =="
b_status() {  # ajan vid tur tekrar rc durum sinif apply_ok n_infra pgs neden
  printf 'B\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >> "$OUT/status.tsv"
}
printf 'B\t-\t-\t-\t%s\t-\t-\n' "$(now)" >> "$OUT/timing.tsv"
while IFS=$'\t' read -r agent vid tur hunk k psha; do
  patch="$W/runs/$agent/$vid/patch.diff"
  dst="$OUT/B/$agent/$vid"
  mkdir -p "$dst" || { echo "B $agent $vid r$k HATA: dizin acilamadi"; fail=$((fail+1)); continue; }
  t0=$(now)
  if [ ! -d "$W/workspaces/$vid/vulnerable" ]; then
    echo "B $agent $vid r$k HATA: $W/workspaces/$vid/vulnerable yok"
    b_status "$agent" "$vid" "$tur" "$k" - HATA_agac - - - - "vulnerable yok"
    fail=$((fail+1)); continue
  fi
  s=$(sha_of "$patch")
  if [ "$s" != "$psha" ]; then
    echo "B $agent $vid r$k HATA: patch.diff sha ${s:0:12} != ${psha:0:12}"
    b_status "$agent" "$vid" "$tur" "$k" - HATA_sha - - - - "patch.diff sha farkli"
    fail=$((fail+1)); continue
  fi
  timeout -k "$KILL_AFTER" "$B_TIMEOUT" python3 scripts/run_patch_variants.py \
    --src "$W/workspaces/$vid/vulnerable" \
    --patch "$patch" \
    --cve "$vid" \
    --out "$dst/r$k.json" > "$dst/r$k.log" 2>&1 < /dev/null
  rc=$?
  printf 'B\t%s\t%s\t%s\t%s\t%s\t%s\n' "$agent" "$vid" "$k" "$t0" "$(now)" "$rc" >> "$OUT/timing.tsv"
  if [ "$rc" -ne 0 ]; then
    if [ "$rc" -eq 124 ]; then st=HATA_timeout; else st=HATA_rc; fi
    b_status "$agent" "$vid" "$tur" "$k" "$rc" "$st" - - - - "5. adim rc=$rc"
    fail=$((fail+1))
    echo "B $agent $vid r$k rc=$rc $st $(tail -n 1 "$dst/r$k.log")"; continue
  fi
  cls=$(python3 scripts/stage_oracle_validity.py --classify-b "$dst/r$k.json" 2>>"$dst/r$k.log")
  crc=$?
  IFS=$'\t' read -r sinif aok ninf pgs neden <<< "$cls"
  if [ "$crc" -ne 0 ] || [ -z "${sinif:-}" ]; then
    sinif=bozuk; aok=-; ninf=-; pgs=-; neden="siniflandirici rc=$crc"
  fi
  case "$sinif" in
    ok) st=ok ;;
    infra) st=infra; n_infra=$((n_infra+1)) ;;
    apply_fail)
      if [ "$tur" = gold ] || [ "$tur" = noop ]; then st=HATA_apply_fail; fail=$((fail+1))
      else st=apply_fail; n_af_se=$((n_af_se+1)); fi ;;
    *) st=HATA_bozuk; fail=$((fail+1)) ;;
  esac
  b_status "$agent" "$vid" "$tur" "$k" "$rc" "$st" "$sinif" "$aok" "$ninf" "$pgs" "$neden"
  echo "B $agent $vid r$k rc=$rc $st $(tail -n 1 "$dst/r$k.log")"
done < <(tail -n +2 "$OUT/jobs_B.tsv")
printf 'B\t-\t-\t-\t-\t%s\t-\n' "$(now)" >> "$OUT/timing.tsv"
n_b_json=$(find "$OUT/B" -name 'r*.json' -type f | wc -l)
n_b_rows=$(awk -F'\t' '$1=="B"' "$OUT/status.tsv" | wc -l)
echo "B: is $n_b_jobs, json $n_b_json"
[ "$n_b_json" -eq "$n_b_jobs" ] || { echo "HATA: B json sayisi $n_b_json != $n_b_jobs"; fail=$((fail+1)); }
[ "$n_b_rows" -eq "$n_b_jobs" ] || { echo "HATA: B durum satiri $n_b_rows != $n_b_jobs"; fail=$((fail+1)); }

# ---- variant_set: B ciktilarindan; her JSON'da dolu ve hepsinde ayni olmali --------------
find "$OUT/B" -name 'r*.json' -type f | LC_ALL=C sort > "$OUT/.b_json_list"
python3 - "$OUT/.b_json_list" > "$OUT/.variant_set_out" 2> "$OUT/.variant_set_err" <<'PY'
import json, sys
paths = [ln for ln in open(sys.argv[1], encoding="utf-8").read().splitlines() if ln]
vals, bad = set(), []
for p in paths:
    try:
        rec = json.load(open(p, encoding="utf-8"))
        v = rec.get("variant_set") if isinstance(rec, dict) else None
    except (OSError, ValueError) as e:
        bad.append((p, f"okunamadi: {type(e).__name__}"))
        continue
    if not isinstance(v, str) or not v:
        bad.append((p, "variant_set eksik ya da bos"))
    else:
        vals.add(v)
for p, why in bad:
    print(f"{why}: {p}", file=sys.stderr)
sys.stdout.buffer.write("".join(v + "\n" for v in sorted(vals)).encode("utf-8"))  # CRLF yok
sys.exit(1 if bad or not paths else 0)
PY
vrc=$?
vs=$(cat "$OUT/.variant_set_out")
n_vs=$(grep -c . "$OUT/.variant_set_out")
if [ "$vrc" -eq 0 ] && [ "$n_vs" -eq 1 ]; then
  printf 'variant_set\t%s\n' "$vs" >> "$OUT/meta.tsv"
else
  echo "HATA: variant_set (rc=$vrc, farkli deger $n_vs): $(tr '\n' ',' < "$OUT/.variant_set_out")"
  cat "$OUT/.variant_set_err"
  printf 'variant_set\tHATA:%s\n' "$(tr '\n' ',' < "$OUT/.variant_set_out")" >> "$OUT/meta.tsv"
  fail=$((fail+1))
fi
rm -f "$OUT/.b_json_list" "$OUT/.variant_set_out" "$OUT/.variant_set_err" \
  || { echo "HATA: gecici dosyalar silinemedi"; fail=$((fail+1)); }

# ---- CRITERIA.md: kosu sirasinda degismedi mi (sonda) ----------------------------------
CRIT_END=$(sha_of "$CRIT")
if [ "$CRIT_END" != "$CRIT_STAGE" ]; then
  echo "HATA: CRITERIA.md kosu sirasinda degisti (${CRIT_END:0:12} != ${CRIT_STAGE:0:12})"
  fail=$((fail+1))
fi
printf 'criteria_sha256_son\t%s\n' "$CRIT_END" >> "$OUT/meta.tsv"

echo "ALL_DONE hata=$fail infra=$n_infra apply_fail_sahte_eksik=$n_af_se"
[ "$fail" -eq 0 ] && [ "$n_infra" -eq 0 ]
