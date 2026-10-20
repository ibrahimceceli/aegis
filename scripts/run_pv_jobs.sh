#!/bin/bash
# Konteynerde calisir (aegis-prep). AEGIS kodunun kopyasinin kokunden cagrilir:
#   docker exec -w /tmp/aegis_is3 aegis-prep bash scripts/run_pv_jobs.sh
# data/results/pv/jobs/jobs.tsv satirlarini (export_pv_jobs.py) sirayla 5. adimdan gecirir.
# Her is: data/results/pv/<gen_id>.json ve .log. Sirayla kosar: ayni CVE'nin
# isleri ortak kaynak agaci paylasir, paralel kosu yaris riski tasir.
# Once, runs/*/<cve>/patch.diff dosyalarinin sha256'sini jobs.tsv ile karsilastirir
# (oracle v2'nin uyguladigi diff ile ayni mi); yalniz yazdirir, kosuyu durdurmaz.
W=${AEGIS_VUL4PY_ROOT:-/mnt/data/ngoctanbui/vul4py/vul4py_v2}
JOBS=data/results/pv/jobs
OUT=data/results/pv
[ -f "$JOBS/jobs.tsv" ] || { echo "jobs.tsv yok: $PWD/$JOBS"; exit 1; }
[ -f scripts/run_patch_variants.py ] || { echo "AEGIS kopyasinin kokunden calistir"; exit 1; }

echo "== sha256 karsilastirmasi (runs/*/<cve>/patch.diff) =="
tail -n +2 "$JOBS/jobs.tsv" | while IFS=$'\t' read -r gid cve exp attempt sha; do
  found=0
  for p in "$W"/runs/*/"$cve"/patch.diff; do
    [ -f "$p" ] || continue
    found=1
    s=$(sha256sum "$p" | cut -d' ' -f1)
    if [ "$s" = "$sha" ]; then m=AYNI; else m=farkli; fi
    echo "gen=$gid $cve $p ${s:0:12} $m"
  done
  [ $found = 1 ] || echo "gen=$gid $cve: runs/*/$cve/patch.diff yok"
done

echo "== 5. adim =="
fail=0
while IFS=$'\t' read -r gid cve exp attempt sha; do
  if [ ! -d "$W/workspaces/$cve/vulnerable" ]; then
    echo "gen=$gid $cve HATA: $W/workspaces/$cve/vulnerable yok"; fail=$((fail+1)); continue
  fi
  rm -f "$OUT/$gid.json"
  python3 scripts/run_patch_variants.py \
    --src "$W/workspaces/$cve/vulnerable" \
    --patch "$JOBS/$gid.diff" \
    --cve "$cve" \
    --generation-id "$gid" \
    --out "$OUT/$gid.json" > "$OUT/$gid.log" 2>&1 < /dev/null
  rc=$?
  if [ $rc -ne 0 ] || [ ! -s "$OUT/$gid.json" ]; then fail=$((fail+1)); st=HATA; else st=ok; fi
  echo "gen=$gid $cve rc=$rc $st $(tail -n 1 "$OUT/$gid.log")"
done < <(tail -n +2 "$JOBS/jobs.tsv")
echo "ALL_DONE hata=$fail"
