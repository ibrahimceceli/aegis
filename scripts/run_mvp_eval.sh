#!/usr/bin/env bash
set -u
set -o pipefail

AEGIS_ROOT="$PWD"
STAGE="/tmp/mvp_stage"
OUT="/tmp/mvp_out"
VUL4PY_ROOT="${AEGIS_VUL4PY_ROOT:-/mnt/data/ngoctanbui/vul4py/vul4py_v2}"
ACCEPTED="data/variants/accepted"
SEMGREP="/opt/aegis-semgrep/bin/semgrep"
RULE_PYTHON="/opt/aegis-semgrep/rules/python.yml"
RULE_SECURITY="/opt/aegis-semgrep/rules/security-audit.yml"
JOBS_PARALLEL="4"
EVAL_TIMEOUT="600"
SKIP_STEP5="0"
CVE_58438_EXCL_REL="dataset/functional_exclusions/CVE-2025-58438.txt"
CVE_58438_EXCL_SHA="da73b65bb035ecbd8f57f39cf12723f718d854e5a22e924cb64040f141e95134"
ORACLE_VERSION="v2.1"

usage() {
  cat <<'EOF'
Kullanim: bash scripts/run_mvp_eval.sh [secenekler]
  --stage <dir>          Varsayilan: /tmp/mvp_stage
  --out <dir>            Varsayilan: /tmp/mvp_out
  --vul4py-root <dir>    Varsayilan: $AEGIS_VUL4PY_ROOT veya /mnt/data/ngoctanbui/vul4py/vul4py_v2
  --accepted <dir>       Varsayilan: data/variants/accepted
  --semgrep <path>       Varsayilan: /opt/aegis-semgrep/bin/semgrep
  --rule-python <path>   Varsayilan: /opt/aegis-semgrep/rules/python.yml
  --rule-security <path> Varsayilan: /opt/aegis-semgrep/rules/security-audit.yml
  --jobs-parallel <n>    Varsayilan: 4
  --eval-timeout <n>     Varsayilan: 600
  --skip-step5           Adim 5 (varyant dogrulama) atlanir
EOF
}

require_arg() {
  if [ "$#" -lt 2 ] || [ -z "$2" ]; then
    echo "HATA: $1 secenegi icin deger gerekli" >&2
    exit 2
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --stage)
      require_arg "$@"
      STAGE="$2"
      shift 2
      ;;
    --out)
      require_arg "$@"
      OUT="$2"
      shift 2
      ;;
    --vul4py-root)
      require_arg "$@"
      VUL4PY_ROOT="$2"
      shift 2
      ;;
    --accepted)
      require_arg "$@"
      ACCEPTED="$2"
      shift 2
      ;;
    --semgrep)
      require_arg "$@"
      SEMGREP="$2"
      shift 2
      ;;
    --rule-python)
      require_arg "$@"
      RULE_PYTHON="$2"
      shift 2
      ;;
    --rule-security)
      require_arg "$@"
      RULE_SECURITY="$2"
      shift 2
      ;;
    --jobs-parallel)
      require_arg "$@"
      JOBS_PARALLEL="$2"
      shift 2
      ;;
    --eval-timeout)
      require_arg "$@"
      EVAL_TIMEOUT="$2"
      shift 2
      ;;
    --skip-step5)
      SKIP_STEP5="1"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "HATA: bilinmeyen secenek: $1" >&2
      exit 2
      ;;
  esac
done

if ! [[ "$JOBS_PARALLEL" =~ ^[1-9][0-9]*$ ]]; then
  echo "HATA: --jobs-parallel pozitif tamsayi olmali: $JOBS_PARALLEL" >&2
  exit 2
fi
if ! [[ "$EVAL_TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
  echo "HATA: --eval-timeout pozitif tamsayi olmali: $EVAL_TIMEOUT" >&2
  exit 2
fi

if [ -n "${AEGIS_PYTHON:-}" ]; then
  PY="$AEGIS_PYTHON"
elif command -v python3 >/dev/null 2>&1 && python3 -c "import sys" >/dev/null 2>&1; then
  PY="python3"
elif command -v python >/dev/null 2>&1 && python -c "import sys" >/dev/null 2>&1; then
  PY="python"
else
  echo "HATA: python3/python bulunamadi" >&2
  exit 2
fi

if [ -L "$OUT" ]; then
  echo "HATA: --out sembolik bag olamaz: $OUT" >&2
  exit 2
fi

STAGE="$("$PY" -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "$STAGE")" || exit 2
OUT="$("$PY" -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "$OUT")" || exit 2
VUL4PY_ROOT="$("$PY" -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "$VUL4PY_ROOT")" || exit 2
ACCEPTED="$("$PY" -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "$ACCEPTED")" || exit 2

if [ ! -f "$AEGIS_ROOT/scripts/run_patch_variants.py" ] || [ ! -f "$AEGIS_ROOT/scripts/run_static_check.py" ]; then
  echo "HATA: betik AEGIS kok dizininden calistirilmalidir: $AEGIS_ROOT" >&2
  exit 2
fi

if [ -L "$OUT" ]; then
  echo "HATA: --out sembolik bag olamaz: $OUT" >&2
  exit 2
fi
if [ -e "$OUT" ]; then
  if [ ! -d "$OUT" ]; then
    echo "HATA: --out dizin degil: $OUT" >&2
    exit 2
  fi
  if [ ! -r "$OUT" ] || [ ! -w "$OUT" ]; then
    echo "HATA: --out dizini okunabilir/yazilabilir degil: $OUT" >&2
    exit 2
  fi
  if ! ls_out="$(ls -A "$OUT")"; then
    echo "HATA: --out dizini listelenemedi: $OUT" >&2
    exit 2
  fi
  if [ -n "$ls_out" ]; then
    echo "UYARI/HATA: cikti dizini bos degil (eski veri karismasin): $OUT" >&2
    exit 2
  fi
fi

JOBS_TSV="$STAGE/jobs.tsv"
STAGE_META="$STAGE/stage_meta.tsv"
if [ ! -f "$JOBS_TSV" ] || [ ! -f "$STAGE_META" ]; then
  echo "HATA: stage/jobs.tsv veya stage/stage_meta.tsv bulunamadi: $STAGE" >&2
  exit 2
fi
if [ -L "$JOBS_TSV" ] || [ -L "$STAGE_META" ]; then
  echo "HATA: stage metadata dosyalari sembolik bag olamaz" >&2
  exit 2
fi

if ! command -v sha256sum >/dev/null 2>&1; then
  echo "HATA: sha256sum bulunamadi" >&2
  exit 2
fi

sha256_file() {
  sha256sum "$1" | awk '{sub(/^\\/, "", $1); print $1}'
}

# stage_meta.tsv ve jobs_tsv_sha256 dogrulamasi
meta_header="$(head -n 1 "$STAGE_META" | tr -d '\r')"
if [ "$meta_header" != $'key\tvalue' ]; then
  echo "HATA: stage_meta.tsv basligi gecersiz: $meta_header" >&2
  exit 2
fi

meta_sha=""
meta_n_jobs=""
meta_oracle_version=""
while IFS=$'\t' read -r mkey mval mextra; do
  mkey="${mkey%$'\r'}"
  mval="${mval%$'\r'}"
  if [ -n "${mextra:-}" ]; then
    echo "HATA: stage_meta.tsv satirinda fazla sutun: $mkey" >&2
    exit 2
  fi
  if [ "$mkey" = "jobs_tsv_sha256" ]; then
    meta_sha="$mval"
  elif [ "$mkey" = "n_jobs" ]; then
    meta_n_jobs="$mval"
  elif [ "$mkey" = "oracle_version_target" ]; then
    meta_oracle_version="$mval"
  fi
done < <(tail -n +2 "$STAGE_META")

if [ -z "$meta_oracle_version" ] || [ "$meta_oracle_version" != "$ORACLE_VERSION" ]; then
  echo "HATA: stage_meta.tsv oracle_version_target gecersiz veya uyumsuz (beklenen=$ORACLE_VERSION, gelen=${meta_oracle_version:-<bos>})" >&2
  exit 2
fi
if [ -z "$meta_sha" ] || ! [[ "$meta_sha" =~ ^[0-9a-f]{64}$ ]]; then
  echo "HATA: stage_meta.tsv jobs_tsv_sha256 gecersiz: $meta_sha" >&2
  exit 2
fi
if [ -z "$meta_n_jobs" ] || ! [[ "$meta_n_jobs" =~ ^[0-9]+$ ]]; then
  echo "HATA: stage_meta.tsv n_jobs gecersiz: $meta_n_jobs" >&2
  exit 2
fi

actual_jobs_sha="$(sha256_file "$JOBS_TSV")"
if [ "$actual_jobs_sha" != "$meta_sha" ]; then
  echo "HATA: jobs.tsv SHA-256 uyusmazligi (meta=$meta_sha, disk=$actual_jobs_sha)" >&2
  exit 2
fi

jobs_header="$(head -n 1 "$JOBS_TSV" | tr -d '\r')"
want_header=$'gen_id\tagent\tcve_id\texperiment\tattempt\tdiff_sha256\trel_patch_path'
if [ "$jobs_header" != "$want_header" ]; then
  echo "HATA: jobs.tsv basligi gecersiz: $jobs_header" >&2
  exit 2
fi

# Her job satirini guvenlik, symlink ve SHA-256 acisindan dogrula
row_count=0
while IFS=$'\t' read -r gen_id agent cve_id experiment attempt diff_sha256 rel_patch_path extra; do
  rel_patch_path="${rel_patch_path%$'\r'}"
  if [ -n "${extra:-}" ]; then
    echo "HATA: jobs.tsv satirinda fazla sutun (gen_id=$gen_id)" >&2
    exit 2
  fi
  if ! [[ "$gen_id" =~ ^[1-9][0-9]*$ ]]; then
    echo "HATA: gecersiz gen_id: $gen_id" >&2
    exit 2
  fi
  if ! [[ "$attempt" =~ ^[1-9][0-9]*$ ]]; then
    echo "HATA: gecersiz attempt: $attempt" >&2
    exit 2
  fi
  if ! [[ "$agent" =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*$ ]]; then
    echo "HATA: gecersiz agent adi: $agent" >&2
    exit 2
  fi
  if ! [[ "$cve_id" =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*$ ]]; then
    echo "HATA: gecersiz cve_id: $cve_id" >&2
    exit 2
  fi
  if ! [[ "$diff_sha256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "HATA: gecersiz diff_sha256: $diff_sha256" >&2
    exit 2
  fi
  if [ -z "$rel_patch_path" ] || [[ "$rel_patch_path" == /* ]] || [[ "$rel_patch_path" == *"\\"* ]] || [[ "$rel_patch_path" =~ ^[A-Za-z]: ]] || [[ "$rel_patch_path" =~ (^|/)\.\.?(/|$) ]] || [[ "$rel_patch_path" == *"//"* ]] || [[ "$rel_patch_path" == */ ]]; then
    echo "HATA: guvensiz rel_patch_path: $rel_patch_path" >&2
    exit 2
  fi
  patch_file="$STAGE/$rel_patch_path"
  if [ -L "$patch_file" ]; then
    echo "HATA: stage yama dosyasi sembolik bag olamaz: $patch_file" >&2
    exit 2
  fi
  if [ ! -f "$patch_file" ]; then
    echo "HATA: stage yama dosyasi bulunamadi: $patch_file" >&2
    exit 2
  fi
  if ! "$PY" -c '
import os, sys
stage_real = os.path.realpath(sys.argv[1])
patch_real = os.path.realpath(sys.argv[2])
if os.path.commonpath([stage_real, patch_real]) != stage_real or patch_real == stage_real:
    sys.exit(1)
' "$STAGE" "$patch_file"; then
    echo "HATA: stage yama dosyasi stage koku disina cikiyor: $rel_patch_path" >&2
    exit 2
  fi
  file_sha="$(sha256_file "$patch_file")"
  if [ "$file_sha" != "$diff_sha256" ]; then
    echo "HATA: patch SHA-256 uyusmazligi ($agent/$cve_id): beklenen=$diff_sha256, disk=$file_sha" >&2
    exit 2
  fi
  row_count=$((row_count + 1))
done < <(tail -n +2 "$JOBS_TSV")

if [ "$row_count" -ne "$meta_n_jobs" ]; then
  echo "HATA: jobs.tsv satir sayisi ($row_count) != stage_meta n_jobs ($meta_n_jobs)" >&2
  exit 2
fi

if [ ! -d "$VUL4PY_ROOT" ]; then
  echo "HATA: --vul4py-root bulunamadi: $VUL4PY_ROOT" >&2
  exit 2
fi

EXCL_FILE="$VUL4PY_ROOT/$CVE_58438_EXCL_REL"
if [ -L "$EXCL_FILE" ]; then
  echo "HATA: v2.1 haric tutma dosyasi sembolik bag olamaz: $EXCL_FILE" >&2
  exit 2
fi
if [ ! -f "$EXCL_FILE" ]; then
  echo "HATA: v2.1 haric tutma dosyasi bulunamadi: $EXCL_FILE" >&2
  exit 2
fi
if [ ! -r "$EXCL_FILE" ]; then
  echo "HATA: v2.1 haric tutma dosyasi okunamiyor: $EXCL_FILE" >&2
  exit 2
fi
actual_excl_sha="$(sha256_file "$EXCL_FILE")"
if [ "$actual_excl_sha" != "$CVE_58438_EXCL_SHA" ]; then
  echo "HATA: CVE-2025-58438.txt SHA-256 uyusmazligi (beklenen=$CVE_58438_EXCL_SHA, disk=$actual_excl_sha)" >&2
  exit 2
fi

# Konteynerde kosan kodun ozeti: ingest-eval yerel kodla karsilastirir (Is 8 denetim (B)).
# run_mvp_eval_sha256 su an calisan betigin kendisi; aegis_code_sha256 aegis/**/*.py ve
# calistirilan/yuklenen Python betikleri (CALLED_SCRIPTS; aegis/code_digest.py, yalniz stdlib).
SELF_SH="${BASH_SOURCE[0]}"
if [ -L "$SELF_SH" ] || [ ! -f "$SELF_SH" ]; then
  echo "HATA: calisan betik duzgun dosya degil: $SELF_SH" >&2
  exit 2
fi
run_mvp_eval_sha="$(sha256_file "$SELF_SH")"
if ! [[ "$run_mvp_eval_sha" =~ ^[0-9a-f]{64}$ ]]; then
  echo "HATA: run_mvp_eval.sh SHA-256 hesaplanamadi: $run_mvp_eval_sha" >&2
  exit 2
fi
if ! aegis_code_sha="$("$PY" -I "$AEGIS_ROOT/aegis/code_digest.py" "$AEGIS_ROOT")"; then
  echo "HATA: aegis kod ozeti hesaplanamadi" >&2
  exit 2
fi
if ! [[ "$aegis_code_sha" =~ ^[0-9a-f]{64}$ ]]; then
  echo "HATA: aegis kod ozeti gecersiz: $aegis_code_sha" >&2
  exit 2
fi

if ! mkdir -p "$OUT/evals" "$OUT/pv" "$OUT/static" "$OUT/logs"; then
  echo "HATA: cikti dizinleri olusturulamadi: $OUT" >&2
  exit 2
fi
if [ -L "$OUT/meta.tsv" ]; then
  echo "HATA: $OUT/meta.tsv sembolik bag olamaz" >&2
  exit 2
fi
meta_tmp="$OUT/.meta.tsv.tmp.$$"
if ! printf 'key\tvalue\noracle_version\t%s\ncve_58438_exclusion_path\t%s\ncve_58438_exclusion_sha256\t%s\njobs_tsv_sha256\t%s\nrun_mvp_eval_sha256\t%s\naegis_code_sha256\t%s\n' \
  "$ORACLE_VERSION" "$CVE_58438_EXCL_REL" "$actual_excl_sha" "$actual_jobs_sha" \
  "$run_mvp_eval_sha" "$aegis_code_sha" > "$meta_tmp" \
  || ! mv -f "$meta_tmp" "$OUT/meta.tsv"; then
  rm -f "$meta_tmp"
  echo "HATA: $OUT/meta.tsv yazilamadi" >&2
  exit 2
fi

INFRA_IDS_TXT="$OUT/logs/infra_ids.txt"
HATA_IDS_TXT="$OUT/logs/hata_ids.txt"
# Onceki kosunun listeleri kalmasin: erken cikista dosya hic olmaz, eskisi okunmaz.
if ! rm -f "$INFRA_IDS_TXT" "$HATA_IDS_TXT"; then
  echo "HATA: eski id listeleri silinemedi: $OUT/logs" >&2
  exit 2
fi

# Etkilenen gen_id listesi: gen_id<TAB>step<TAB>kind<TAB>reason (kind: timeout | other)
write_id_list() {
  local dest="$1"
  shift
  local tmp="$dest.tmp.$$"
  if ! { printf 'gen_id\tstep\tkind\treason\n'; if [ "$#" -gt 0 ]; then printf '%s\n' "$@"; fi; } > "$tmp" \
    || ! mv -f "$tmp" "$dest"; then
    rm -f "$tmp" "$dest"
    echo "HATA: $dest yazilamadi" >&2
    return 1
  fi
  return 0
}

if [ "$row_count" -eq 0 ]; then
  write_id_list "$INFRA_IDS_TXT" || exit 2
  write_id_list "$HATA_IDS_TXT" || exit 2
  echo "ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0"
  exit 0
fi

if ! mkdir -p "$OUT/static_jobs" "$VUL4PY_ROOT/runs"; then
  echo "HATA: calisma dizinleri olusturulamadi" >&2
  exit 2
fi

STATUS_DIR="$(mktemp -d)" || exit 2
if [ -z "$STATUS_DIR" ] || [ ! -d "$STATUS_DIR" ]; then
  echo "HATA: gecici durum dizini olusturulamadi" >&2
  exit 2
fi
trap 'rm -rf -- "$STATUS_DIR"' EXIT INT TERM

# Durum isareti: $STATUS_DIR/<gen_id>.<hata|infra>, icerik "gen_id<TAB>step<TAB>kind<TAB>reason"
mark_status() {
  local gen_id="$1" ext="$2" kind="$3" reason="$4"
  if ! printf '%s\tstep1-4\t%s\t%s\n' "$gen_id" "$kind" "$reason" > "$STATUS_DIR/${gen_id}.${ext}"; then
    echo "HATA: durum isareti yazilamadi gen=$gen_id ($ext $kind $reason)" >&2
    return 1
  fi
  return 0
}

run_one() {
  local gen_id="$1"
  local agent="$2"
  local cve_id="$3"
  local rel_patch_path="$4"

  local stage_patch="$STAGE/$rel_patch_path"
  local run_dir="$VUL4PY_ROOT/runs/$agent/$cve_id"
  local out_dir="$OUT/evals/$agent/$cve_id"
  mkdir -p "$run_dir" "$out_dir"
  rm -f "$run_dir/patch.diff" "$run_dir/eval.json" "$run_dir/eval.log" "$run_dir/run.log"
  if ! cp "$stage_patch" "$run_dir/patch.diff"; then
    mark_status "$gen_id" hata other cp_patch
    echo "step1-4 gen=$gen_id $agent $cve_id status=HATA(cp_patch)"
    return 1
  fi

  # elapsed_s kilit beklemesini saymaz: t0, kilit alindiktan sonra alt kabukta yazilir.
  local t0_file="$STATUS_DIR/${gen_id}.t0"
  local t0="$SECONDS"
  (
    cd "$VUL4PY_ROOT" || exit 1
    export PYTHONUNBUFFERED=1
    exec 9>"$VUL4PY_ROOT/runs/.lock_${cve_id}" || exit 1
    flock 9 || exit 1
    printf '%s\n' "$SECONDS" > "$t0_file"
    timeout -k 30 "$EVAL_TIMEOUT" \
      "$PY" -u scripts/evaluate.py --agent "$agent" --vuln-id "$cve_id"
  ) > "$run_dir/run.log" 2>&1
  local rc="$?"
  local now="$SECONDS"
  if [ -s "$t0_file" ]; then
    local t0_locked
    t0_locked="$(head -n 1 "$t0_file")"
    case "$t0_locked" in
      ''|*[!0-9]*) ;;
      *) t0="$t0_locked" ;;
    esac
  fi
  local elapsed="$((now - t0))"

  if [ ! -f "$run_dir/eval.json" ]; then
    # notes yalniz sabit metin tasir: karar kurallari "timeout" alt dizesine bakar,
    # run.log izi ayri alana (run_log_tail) yazilir ki karar degismesin.
    if ! "$PY" -c '
import json, os, sys
out_path, agent, vid, elapsed_str, rc_str, log_path = sys.argv[1:7]
rc_i = int(rc_str)
if rc_i == 124:
    notes = f"timeout: evaluate rc={rc_i} (zaman asimi)"
else:
    notes = f"infra: evaluate rc={rc_i} (cokme / eksik eval.json)"
# Yalniz son 64 KiB okunur (log sinirsiz buyuyebilir); sembolik bag izlenmez.
try:
    fd = os.open(log_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as f:
        f.seek(0, os.SEEK_END)
        f.seek(max(0, f.tell() - 65536))
        text = f.read().decode("utf-8", errors="replace")
    tail = "".join(text.splitlines(keepends=True)[-20:])[-4000:]
except OSError as exc:
    tail = f"<run.log okunamadi: {exc}>"
doc = {
    "agent": agent,
    "vuln_id": vid,
    "apply_ok": None,
    "functional_rc": None,
    "exploit_rc": None,
    "plausible": False,
    "elapsed_s": int(elapsed_str),
    "evaluate_rc": rc_i,
    "clean_functional": True,
    "notes": notes,
    "run_log_tail": tail,
}
with open(out_path, "w", encoding="utf-8", newline="\n") as f:
    json.dump(doc, f, ensure_ascii=False, indent=1)
    f.write("\n")
' "$run_dir/eval.json" "$agent" "$cve_id" "$elapsed" "$rc" "$run_dir/run.log"; then
      mark_status "$gen_id" hata other "fallback_eval_json(rc=$rc)"
      echo "step1-4 gen=$gen_id $agent $cve_id status=HATA(fallback_eval_json)"
      return 1
    fi
    : > "$run_dir/eval.log"
  fi

  rm -rf "$VUL4PY_ROOT/workspaces/$cve_id/${agent}_candidate"

  local f
  for f in eval.json eval.log run.log; do
    if [ -L "$out_dir/$f" ]; then
      rm -f "$out_dir/$f"
    fi
    if [ -L "$run_dir/$f" ]; then
      mark_status "$gen_id" hata other "symlink_out:$f"
      echo "step1-4 gen=$gen_id $agent $cve_id status=HATA(symlink_out:$f)"
      return 1
    fi
    if [ -f "$run_dir/$f" ]; then
      if ! cp -P "$run_dir/$f" "$out_dir/$f"; then
        mark_status "$gen_id" hata other "cp_out:$f"
        echo "step1-4 gen=$gen_id $agent $cve_id status=HATA(cp_out)"
        return 1
      fi
    fi
  done

  if [ ! -f "$out_dir/eval.json" ]; then
    mark_status "$gen_id" hata other missing_eval_json
    echo "step1-4 gen=$gen_id $agent $cve_id status=HATA(missing_eval_json)"
    return 1
  fi

  # INFRA alt turu decide_original ile ayni kurala dayanir: notes icinde "timeout" -> timeout.
  local check_res
  check_res="$("$PY" -c '
import json, sys
p = sys.argv[1]
try:
    with open(p, encoding="utf-8-sig") as f:
        ev = json.load(f)
except Exception:
    print("HATA")
    sys.exit(0)
apply_ok = ev.get("apply_ok")
if apply_ok is None or (apply_ok is True and (ev.get("functional_rc") is None or ev.get("exploit_rc") is None)):
    print("INFRA_TIMEOUT" if "timeout" in (ev.get("notes") or "") else "INFRA_OTHER")
else:
    print("OK")
' "$out_dir/eval.json" 2>/dev/null)" || check_res="HATA"

  if [ "$check_res" = "OK" ]; then
    :
  elif [ "$check_res" = "INFRA_TIMEOUT" ]; then
    mark_status "$gen_id" infra timeout "rc=$rc elapsed_s=$elapsed" || return 1
  elif [ "$check_res" = "INFRA_OTHER" ]; then
    mark_status "$gen_id" infra other "rc=$rc elapsed_s=$elapsed" || return 1
  else
    mark_status "$gen_id" hata other "bad_eval_json(rc=$rc)" || return 1
  fi
  echo "step1-4 gen=$gen_id $agent $cve_id rc=$rc elapsed_s=$elapsed status=$check_res"
  return 0
}

export -f run_one mark_status
export STAGE OUT VUL4PY_ROOT EVAL_TIMEOUT PY STATUS_DIR

xargs_rc=0
while IFS=$'\t' read -r gen_id agent cve_id experiment attempt diff_sha256 rel_patch_path; do
  rel_patch_path="${rel_patch_path%$'\r'}"
  printf '%s\0%s\0%s\0%s\0' "$gen_id" "$agent" "$cve_id" "$rel_patch_path"
done < <(tail -n +2 "$JOBS_TSV") | xargs -0 -n 4 -P "$JOBS_PARALLEL" bash -c 'run_one "$1" "$2" "$3" "$4"' _ || xargs_rc=$?

hata=0
infra=0
infra_timeout=0
infra_other=0
infra_lines=()
hata_lines=()
if [ "$xargs_rc" -ne 0 ]; then
  hata=$((hata + 1))
  hata_lines+=("-"$'\t'"step1-4"$'\t'"other"$'\t'"xargs_rc=$xargs_rc")
fi
for marker in "$STATUS_DIR"/*.hata; do
  [ -e "$marker" ] || continue
  hata=$((hata + 1))
  line="$(head -n 1 "$marker")"
  if [ -z "$line" ]; then
    marker_gid="${marker##*/}"
    line="${marker_gid%.*}"$'\t'"step1-4"$'\t'"other"$'\t'"marker_corrupt"
  fi
  hata_lines+=("$line")
done
for marker in "$STATUS_DIR"/*.infra; do
  [ -e "$marker" ] || continue
  infra=$((infra + 1))
  line="$(head -n 1 "$marker")"
  if [ -z "$line" ]; then
    marker_gid="${marker##*/}"
    line="${marker_gid%.*}"$'\t'"step1-4"$'\t'"other"$'\t'"marker_corrupt"
  fi
  infra_lines+=("$line")
  kind="$(printf '%s\n' "$line" | cut -f3)"
  if [ "$kind" = "timeout" ]; then
    infra_timeout=$((infra_timeout + 1))
  else
    infra_other=$((infra_other + 1))
  fi
done

# Adim 5 ve Adim 6: sadece plausible == True isler icin sirayla
static_jobs_tsv="$OUT/static_jobs/jobs.tsv"
if ! printf 'gen_id\tcve_id\texperiment\tattempt\tdiff_sha256\n' > "$static_jobs_tsv"; then
  echo "HATA: $static_jobs_tsv yazilamadi" >&2
  exit 2
fi
plausible_ids=()

while IFS=$'\t' read -r gen_id agent cve_id experiment attempt diff_sha256 rel_patch_path; do
  rel_patch_path="${rel_patch_path%$'\r'}"
  eval_json="$OUT/evals/$agent/$cve_id/eval.json"
  if [ ! -f "$eval_json" ]; then
    echo "HATA: beklenen eval.json bulunamadi: $eval_json" >&2
    hata=$((hata + 1))
    hata_lines+=("$gen_id"$'\t'"step5-6"$'\t'"other"$'\t'"missing_eval_json")
    continue
  fi
  is_plausible="$("$PY" -c '
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8-sig") as f:
        ev = json.load(f)
    print("1" if ev.get("plausible") is True else "0")
except Exception:
    print("HATA")
' "$eval_json" 2>/dev/null)" || is_plausible="HATA"

  if [ "$is_plausible" = "0" ]; then
    continue
  elif [ "$is_plausible" != "1" ]; then
    echo "HATA: bozuk eval.json: $eval_json" >&2
    hata=$((hata + 1))
    hata_lines+=("$gen_id"$'\t'"step5-6"$'\t'"other"$'\t'"bad_eval_json")
    continue
  fi

  plausible_ids+=("$gen_id")
  stage_patch="$STAGE/$rel_patch_path"

  # Adim 5: varyant dogrulama
  if [ "$SKIP_STEP5" != "1" ]; then
    if [ ! -d "$ACCEPTED" ] || [ ! -f "$ACCEPTED/manifest.json" ]; then
      echo "HATA: --accepted dizini veya manifest.json eksik: $ACCEPTED" >&2
      hata=$((hata + 1))
      hata_lines+=("$gen_id"$'\t'"step5"$'\t'"other"$'\t'"accepted_missing")
    elif [ -f "$ACCEPTED/${cve_id}.json" ]; then
      pv_out="$OUT/pv/${gen_id}.json"
      pv_log="$OUT/logs/pv_${gen_id}.log"
      if [ ! -d "$VUL4PY_ROOT/workspaces/$cve_id/vulnerable" ]; then
        echo "HATA: $VUL4PY_ROOT/workspaces/$cve_id/vulnerable yok (gen=$gen_id)" >&2
        hata=$((hata + 1))
        hata_lines+=("$gen_id"$'\t'"step5"$'\t'"other"$'\t'"vulnerable_workspace_missing")
      else
        "$PY" "$AEGIS_ROOT/scripts/run_patch_variants.py" \
          --src "$VUL4PY_ROOT/workspaces/$cve_id/vulnerable" \
          --patch "$stage_patch" \
          --cve "$cve_id" \
          --accepted "$ACCEPTED" \
          --generation-id "$gen_id" \
          --out "$pv_out" > "$pv_log" 2>&1 < /dev/null
        pv_rc="$?"
        if [ "$pv_rc" -ne 0 ] || [ ! -s "$pv_out" ]; then
          echo "step5 gen=$gen_id $cve_id rc=$pv_rc HATA"
          hata=$((hata + 1))
          hata_lines+=("$gen_id"$'\t'"step5"$'\t'"other"$'\t'"pv_rc=$pv_rc")
        else
          pv_state="$("$PY" -c '
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        rec = json.load(f)
except Exception:
    print("HATA")
    sys.exit(0)
if not rec.get("apply_ok") or rec.get("infra_ids"):
    print("INFRA")
else:
    print("OK")
' "$pv_out" 2>/dev/null)" || pv_state="HATA"
          if [ "$pv_state" = "OK" ]; then
            :
          elif [ "$pv_state" = "INFRA" ]; then
            infra=$((infra + 1))
            infra_other=$((infra_other + 1))
            infra_lines+=("$gen_id"$'\t'"step5"$'\t'"other"$'\t'"patch_variants_infra")
          else
            hata=$((hata + 1))
            hata_lines+=("$gen_id"$'\t'"step5"$'\t'"other"$'\t'"bad_pv_json")
          fi
          echo "step5 gen=$gen_id $cve_id rc=$pv_rc status=$pv_state"
        fi
      fi
    fi
  fi

  # Adim 6 icin is hazirla
  if [ -L "$OUT/static_jobs/${gen_id}.diff" ]; then
    rm -f "$OUT/static_jobs/${gen_id}.diff"
  fi
  if ! cp "$stage_patch" "$OUT/static_jobs/${gen_id}.diff"; then
    echo "HATA: static diff kopyalanamadi (gen=$gen_id)" >&2
    hata=$((hata + 1))
    hata_lines+=("$gen_id"$'\t'"step6"$'\t'"other"$'\t'"cp_static_diff")
    continue
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$gen_id" "$cve_id" "$experiment" "$attempt" "$diff_sha256" >> "$static_jobs_tsv"
done < <(tail -n +2 "$JOBS_TSV")

# Adim 6: sadece plausible is varsa calistir
if [ "${#plausible_ids[@]}" -gt 0 ]; then
  static_log="$OUT/logs/static.log"
  "$PY" "$AEGIS_ROOT/scripts/run_static_check.py" \
    --semgrep "$SEMGREP" \
    --rules "p/python=$RULE_PYTHON" \
    --rules "p/security-audit=$RULE_SECURITY" \
    --jobs "$static_jobs_tsv" \
    --vul4py-root "$VUL4PY_ROOT" \
    --out-dir "$OUT/static" > "$static_log" 2>&1 < /dev/null
  st_rc="$?"
  if [ "$st_rc" -ne 0 ]; then
    echo "step6 rc=$st_rc HATA"
    hata=$((hata + 1))
    hata_lines+=("-"$'\t'"step6"$'\t'"other"$'\t'"static_rc=$st_rc")
  fi
  for gid in "${plausible_ids[@]}"; do
    st_json="$OUT/static/${gid}.json"
    if [ ! -s "$st_json" ]; then
      hata=$((hata + 1))
      hata_lines+=("$gid"$'\t'"step6"$'\t'"other"$'\t'"missing_static_json")
      continue
    fi
    st_state="$("$PY" -c '
import json, sys
try:
    with open(sys.argv[1], encoding="utf-8") as f:
        rec = json.load(f)
    print("INFRA" if rec.get("decision") == "infra_error" else "OK")
except Exception:
    print("HATA")
' "$st_json" 2>/dev/null)" || st_state="HATA"
    if [ "$st_state" = "OK" ]; then
      :
    elif [ "$st_state" = "INFRA" ]; then
      infra=$((infra + 1))
      infra_other=$((infra_other + 1))
      infra_lines+=("$gid"$'\t'"step6"$'\t'"other"$'\t'"static_infra_error")
    else
      hata=$((hata + 1))
      hata_lines+=("$gid"$'\t'"step6"$'\t'"other"$'\t'"bad_static_json")
    fi
  done
fi

if ! write_id_list "$INFRA_IDS_TXT" ${infra_lines[@]+"${infra_lines[@]}"}; then
  hata=$((hata + 1))
fi
if ! write_id_list "$HATA_IDS_TXT" ${hata_lines[@]+"${hata_lines[@]}"}; then
  hata=$((hata + 1))
fi

echo "ALL_DONE hata=$hata infra=$infra infra_timeout=$infra_timeout infra_other=$infra_other"
if [ "$hata" -gt 0 ] || [ "$infra" -gt 0 ]; then
  exit 1
fi
exit 0
