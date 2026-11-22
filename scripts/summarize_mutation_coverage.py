"""Plan 6.3.1 iş 7: mutasyon kapsamı tablosunu (bölüm 6.3.1(3)) üretir.

DB açılmaz; payload_annotations.json ve data/variants/accepted/<CVE>.json okunmaz.
Yalnızca dondurulmuş özet ve kayıt dosyaları okunur, sha256 ve tutarlılık denetimi
yapılır, eksik/çelişkili girdide çıkış kodu 2 ile hiçbir çıktı yazılmaz.

Kullanım:
    .venv/Scripts/python.exe scripts/summarize_mutation_coverage.py
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import shutil
import sys
import traceback
from pathlib import Path
from typing import Optional, Sequence, TextIO

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import eligibility as el  # noqa: E402
from aegis import mutation_coverage as MC  # noqa: E402
from aegis.oracle_validity import EnvError, InputError, sha256  # noqa: E402
from aegis.oracle_validity_summary import PATCH_COLUMNS, tsv  # noqa: E402

USABLE32_SHA256 = "2e96fa6afd105bacdcbfbc64533e94239fc02d2831ae70f711a5b3a50109a56f"
PAYLOAD_COVERAGE_SHA256 = "a68b48aea0b06d05a93ed0fcff41b64ad52e34ce1fc94f50176ad17746e49167"
ACCEPTED_MANIFEST_SHA256 = "63d948cd859a12ae43677aca36f5096fa048f03246f6039e82b66bb16113cc30"
OV_PATCHES_SHA256 = "6d1f28fcb0b28e0e2545ab5c5ecefa2fd29b713dd37f37cb1ab7889f0dcb606b"
CRITERIA_SHA256 = "ca1e3a9564c1dbc6f0b81cca688ca812faa5a2337d7da888cbe1a11bb3ceb3de"

EXPECT_EXAMPLES = 32
EXPECT_APPLICABLE = 15
EXPECT_MEASURED = 87
EXPECT_ACCEPTED = 49

OUTPUTS = ("examples.tsv", "cwe_coverage.tsv", "group_coverage.tsv", "meta.tsv")
CODE_FILES = (
    "aegis/mutation_coverage.py",
    "scripts/summarize_mutation_coverage.py",
    "aegis/eligibility.py",
    "aegis/oracle_validity_summary.py",
    "aegis/oracle_validity.py",
)
COVERAGE_COLUMNS = (
    "cve_id", "cwe", "cwe_source", "catalog_row", "operator_status", "operator_families",
    "assertion_kind", "payload_in_test", "assertion_generalizes", "gate_discriminates",
    "variant_space", "eligibility", "needs_new_operators", "reason",
)
CRLF, LF = bytes((13, 10)), bytes((10,))


class _WriteEnvError(EnvError):
    """Yazma başlatıldıktan veya yedek kalıntı bırakıldıktan sonra oluşan ortam hatası."""


def _lf(path: Path) -> bytes:
    """Kod sha256'sı checkout satır sonundan bağımsız olsun."""
    return path.read_bytes().replace(CRLF, LF)


def _decode_lf(raw: bytes, label: str) -> str:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise InputError(f"{label} UTF-8 değil: {e}") from e
    if not text.endswith("\n") or "\r" in text:
        raise InputError(f"{label} LF ile bitmiyor ya da CR içeriyor")
    return text


def _read_checked(path: Path, expected_sha: str, label: str) -> str:
    if not path.is_file():
        raise InputError(f"{label} yok: {path.name}")
    raw = path.read_bytes()
    got = sha256(raw)
    if got != expected_sha:
        raise InputError(f"{label} sha256 {got} != dondurulmuş {expected_sha}")
    return _decode_lf(raw, label)


def _read_lf_optional_sha(path: Path, label: str) -> str:
    if not path.is_file():
        raise InputError(f"{label} yok: {path.name}")
    return _decode_lf(path.read_bytes(), label)


def _read_tsv(text: str, columns: Sequence[str], label: str) -> list[dict[str, str]]:
    reader = csv.reader(io.StringIO(text), delimiter="\t", quoting=csv.QUOTE_NONE)
    try:
        try:
            head = next(reader)
        except StopIteration as e:
            raise InputError(f"{label}: başlık yok") from e
        if tuple(head) != tuple(columns):
            raise InputError(f"{label}: sütun başlığı beklenen değil: {head!r}")
        rows: list[dict[str, str]] = []
        for idx, row in enumerate(reader, 2):
            if len(row) != len(columns):
                raise InputError(f"{label} satır {idx}: {len(row)} != {len(columns)} sütun")
            rows.append(dict(zip(columns, row)))
    except csv.Error as e:
        raise InputError(f"{label} TSV okunamadı: {e}") from e
    return rows


def _int_strict(val: object, label: str) -> int:
    if not isinstance(val, int) or isinstance(val, bool):
        raise InputError(f"{label}: tamsayı değil: {val!r}")
    return val


def _parse_usable(text: str) -> list[str]:
    ids: list[str] = []
    seen: set[str] = set()
    for idx, line in enumerate(text.splitlines(), 1):
        cid = line.strip()
        if not cid or cid != line:
            raise InputError(f"usable32 satır {idx} boş ya da boşluklu: {line!r}")
        if cid in seen:
            raise InputError(f"usable32 yinelenen örnek: {cid}")
        seen.add(cid)
        ids.append(cid)
    if len(ids) != EXPECT_EXAMPLES:
        raise InputError(f"usable32 örnek sayısı {len(ids)} != {EXPECT_EXAMPLES}")
    return ids


def _parse_manifest(text: str, applicable_ids: set[str]) -> dict[str, tuple[int, int, int]]:
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError) as e:
        raise InputError(f"manifest.json okunamadı: {type(e).__name__}: {e}") from e
    if not isinstance(doc, dict) or not isinstance(doc.get("examples"), list):
        raise InputError("manifest.json: examples listesi yok")
    out: dict[str, tuple[int, int, int]] = {}
    for idx, item in enumerate(doc["examples"]):
        if not isinstance(item, dict) or not isinstance(item.get("cve_id"), str) or not item["cve_id"]:
            raise InputError(f"manifest.json examples[{idx}] biçimsiz")
        cid = item["cve_id"]
        if cid in out:
            raise InputError(f"manifest.json yinelenen örnek: {cid}")
        measured = _int_strict(item.get("measured"), f"manifest {cid} measured")
        accepted = _int_strict(item.get("accepted"), f"manifest {cid} accepted")
        acc_ids = item.get("accepted_ids")
        if (not isinstance(acc_ids, list)
                or not all(isinstance(x, str) and x for x in acc_ids)
                or len(set(acc_ids)) != len(acc_ids)):
            raise InputError(f"manifest {cid} accepted_ids biçimsiz")
        if len(acc_ids) != accepted or accepted < 1 or measured < accepted:
            raise InputError(f"manifest {cid} tutarsız sayılar: measured={measured}, accepted={accepted}")
        if "original" not in acc_ids:
            raise InputError(f"manifest {cid} accepted_ids içinde 'original' yok")
        non_id = sum(1 for x in acc_ids if x != "original")
        out[cid] = (measured, accepted, non_id)
    if set(out) != applicable_ids:
        raise InputError(f"manifest kümesi applicable ile farklı: fazla={sorted(set(out) - applicable_ids)}, "
                         f"eksik={sorted(applicable_ids - set(out))}")
    if len(out) != EXPECT_APPLICABLE:
        raise InputError(f"applicable sayısı {len(out)} != {EXPECT_APPLICABLE}")
    tot_m = sum(v[0] for v in out.values())
    tot_a = sum(v[1] for v in out.values())
    if tot_m != EXPECT_MEASURED or tot_a != EXPECT_ACCEPTED:
        raise InputError(f"manifest toplamları measured={tot_m} (beklenen {EXPECT_MEASURED}), "
                         f"accepted={tot_a} (beklenen {EXPECT_ACCEPTED})")
    return out


def _parse_ov(ov_patches_text: str, ov_meta_text: str,
              manifest: dict[str, tuple[int, int, int]]) -> tuple[dict[str, str], dict[str, int]]:
    ov_meta_rows = _read_tsv(ov_meta_text, ("anahtar", "deger"), "oracle_validity/meta.tsv")
    ov_meta: dict[str, str] = {}
    for r in ov_meta_rows:
        if r["anahtar"] in ov_meta:
            raise InputError(f"oracle_validity/meta.tsv: {r['anahtar']} iki kez")
        ov_meta[r["anahtar"]] = r["deger"]
    if ov_meta.get("criteria_sha256") != CRITERIA_SHA256:
        raise InputError(f"oracle_validity/meta.tsv criteria_sha256 tutmuyor: "
                         f"{ov_meta.get('criteria_sha256')!r}")

    patch_rows = _read_tsv(ov_patches_text, PATCH_COLUMNS, "oracle_validity/patches.tsv")
    sahte: dict[str, str] = {}
    eksik_cnt: dict[str, int] = {}
    seen_eksik: set[tuple[str, str]] = set()
    for r in patch_rows:
        grup = r["grup"]
        if grup == "sahte":
            vid = r["vid"]
            if vid in sahte:
                raise InputError(f"oracle_validity/patches.tsv: sahte {vid} iki kez")
            if vid not in manifest:
                raise InputError(f"oracle_validity/patches.tsv: sahte {vid} applicable değil")
            yi = r["yalniz_identity"]
            if yi not in ("0", "1"):
                raise InputError(f"oracle_validity/patches.tsv: {vid} yalniz_identity biçimsiz: {yi!r}")
            _, _, non_id = manifest[vid]
            if (yi == "1") != (non_id == 0):
                raise InputError(f"yalniz_identity tutarsız: {vid} yi={yi}, non_id={non_id}")
            try:
                sahte[vid] = MC.sahte_funnel_step(r["huni"], r["yakalandi"])
            except ValueError as e:
                raise InputError(f"oracle_validity/patches.tsv {vid}: {e}") from e
        elif grup == "eksik":
            vid = r["vid"]
            if vid not in manifest:
                raise InputError(f"oracle_validity/patches.tsv: eksik {vid} applicable değil")
            hunk_no = r["hunk_no"]
            if not hunk_no or hunk_no == "-":
                raise InputError(f"oracle_validity/patches.tsv: eksik {vid} hunk_no biçimsiz: {hunk_no!r}")
            key = (vid, hunk_no)
            if key in seen_eksik:
                raise InputError(f"oracle_validity/patches.tsv: eksik {vid}/{hunk_no} iki kez")
            seen_eksik.add(key)
            eksik_cnt[vid] = eksik_cnt.get(vid, 0) + 1
        elif grup not in ("gold", "noop"):
            raise InputError(f"oracle_validity/patches.tsv: beklenmeyen grup: {grup!r}")
    if set(sahte) != set(manifest):
        raise InputError(f"oracle_validity sahte kümesi applicable ile farklı: "
                         f"{sorted(set(sahte) ^ set(manifest))}")
    return sahte, eksik_cnt


def _parse_coverage(cov_text: str, usable_ids: Sequence[str]) -> dict[str, dict[str, str]]:
    cov_rows = _read_tsv(cov_text, COVERAGE_COLUMNS, "payload_coverage.tsv")
    by_id: dict[str, dict[str, str]] = {}
    for r in cov_rows:
        cid = r["cve_id"]
        if cid in by_id:
            raise InputError(f"payload_coverage yinelenen örnek: {cid}")
        by_id[cid] = r
    if set(by_id) != set(usable_ids):
        raise InputError(f"payload_coverage kümesi usable32 ile farklı: "
                         f"fazla={sorted(set(by_id) - set(usable_ids))}, "
                         f"eksik={sorted(set(usable_ids) - set(by_id))}")
    for cid in usable_ids:
        r = by_id[cid]
        errs = el.validate(r)
        if errs:
            raise InputError(f"eligibility.validate başarısız: {errs}")
        want_elig = el.classify(r)
        want_reason = el.reason(r)
        want_needs = str(int(el.needs_new_operators(r)))
        if (r["eligibility"], r["reason"], r["needs_new_operators"]) != (want_elig, want_reason, want_needs):
            raise InputError(
                f"payload_coverage {cid} eligibility türetimiyle tutmuyor: "
                f"({r['eligibility']}, {r['reason']}, {r['needs_new_operators']}) != "
                f"({want_elig}, {want_reason}, {want_needs})"
            )
    return by_id


def _build_examples(
    usable_ids: Sequence[str],
    by_id: dict[str, dict[str, str]],
    manifest: dict[str, tuple[int, int, int]],
    sahte_step: dict[str, str],
    eksik_cnt: dict[str, int],
) -> list[MC.ExampleCoverage]:
    examples: list[MC.ExampleCoverage] = []
    for cid in sorted(usable_ids):
        r = by_id[cid]
        grup = MC.catalog_group(r["catalog_row"], r["eligibility"], r["cwe"])
        m_var, a_var, non_id = manifest.get(cid, (0, 0, 0))
        scope = MC.pgs_scope(r["eligibility"], m_var, a_var, non_id)
        examples.append(MC.ExampleCoverage(
            cve_id=cid,
            cwe=r["cwe"],
            cwe_source=r["cwe_source"],
            catalog_row=r["catalog_row"],
            katalog_grubu=grup,
            operator_status=r["operator_status"],
            operator_families=r["operator_families"],
            assertion_kind=r["assertion_kind"],
            payload_in_test=r["payload_in_test"],
            assertion_generalizes=r["assertion_generalizes"],
            gate_discriminates=r["gate_discriminates"],
            variant_space=r["variant_space"],
            eligibility=r["eligibility"],
            needs_new_operators=int(r["needs_new_operators"]),
            reason=r["reason"],
            measured_variants=m_var,
            accepted_variants=a_var,
            non_identity_accepted=non_id,
            pgs_kapsami=scope,
            ov_sahte_huni=sahte_step.get(cid, "-"),
            ov_eksik_yama=eksik_cnt.get(cid, 0),
        ))
    return examples


def _build_meta(
    tot: MC.AggregateCounts,
    cwe_count: int,
    group_count: int,
    code_hashes: Sequence[tuple[str, str]],
) -> list[tuple[str, str]]:
    return [
        ("usable32_sha256", USABLE32_SHA256),
        ("payload_coverage_sha256", PAYLOAD_COVERAGE_SHA256),
        ("accepted_manifest_sha256", ACCEPTED_MANIFEST_SHA256),
        ("oracle_validity_patches_sha256", OV_PATCHES_SHA256),
        ("oracle_validity_criteria_sha256", CRITERIA_SHA256),
        ("kod_sha256_yontemi", "LF'ye normalize edilmiş baytların sha256'sı (CRLF -> LF)"),
        *code_hashes,
        ("toplam_ornek", str(tot.n)),
        ("cwe_sayisi", str(cwe_count)),
        ("katalog_grubu_sayisi", str(group_count)),
        ("plan_6_1_orneksiz_cwe", ", ".join(MC.PLAN_6_1_UNREPRESENTED_CWES)),
        ("uygulanabilir", str(tot.app)),
        ("etkin_pgs_ornek", str(tot.etkin)),
        ("yalniz_identity_ornek", str(tot.yid)),
        ("kismen", str(tot.part)),
        ("uygulanamaz", str(tot.na)),
        ("olculen_varyant", str(tot.measured)),
        ("kabul_varyant", str(tot.accepted)),
        ("identity_disi_kabul", str(tot.non_id)),
        ("yasak_girdi_politikasi", "DB açılmaz; payload_annotations.json ve accepted/<CVE>.json okunmaz"),
    ]


def build(usable_path: Path, coverage_path: Path, manifest_path: Path,
          ov_patches_path: Path, ov_meta_path: Path) -> dict[str, bytes]:
    """Bütün girdileri denetler ve 4 TSV dosyasının baytlarını üretir."""
    usable_ids = _parse_usable(_read_checked(usable_path, USABLE32_SHA256, "usable32.txt"))
    cov_text = _read_checked(coverage_path, PAYLOAD_COVERAGE_SHA256, "payload_coverage.tsv")
    man_text = _read_checked(manifest_path, ACCEPTED_MANIFEST_SHA256, "accepted/manifest.json")
    ov_patches_text = _read_checked(ov_patches_path, OV_PATCHES_SHA256, "oracle_validity/patches.tsv")
    ov_meta_text = _read_lf_optional_sha(ov_meta_path, "oracle_validity/meta.tsv")

    by_id = _parse_coverage(cov_text, usable_ids)
    app_ids = {cid for cid, r in by_id.items() if r["eligibility"] == "applicable"}
    manifest = _parse_manifest(man_text, app_ids)
    sahte_step, eksik_cnt = _parse_ov(ov_patches_text, ov_meta_text, manifest)

    try:
        examples = _build_examples(usable_ids, by_id, manifest, sahte_step, eksik_cnt)
        cwe_rows = MC.cwe_table(examples)
        group_rows = MC.group_table(examples)
        ex_rows = MC.example_table(examples)
        tot = MC._aggregate_counts(examples)
    except ValueError as e:
        raise InputError(f"kapsam tablosu hesaplanamadı: {e}") from e

    code_hashes = [(f"kod_sha256:{f}", sha256(_lf(ROOT / f))) for f in CODE_FILES]
    meta_rows = _build_meta(tot, len(cwe_rows) - 1, len(group_rows) - 1, code_hashes)
    return {
        "examples.tsv": tsv(MC.EXAMPLE_COLUMNS, ex_rows),
        "cwe_coverage.tsv": tsv(MC.CWE_COLUMNS, cwe_rows),
        "group_coverage.tsv": tsv(MC.GROUP_COLUMNS, group_rows),
        "meta.tsv": tsv(("anahtar", "deger"), meta_rows),
    }


def _resolve_out_paths(out_dir: Path) -> tuple[Path, Path, Path]:
    if out_dir.name in (".", "..") or any(part in (".", "..") for part in out_dir.parts):
        raise EnvError(f"çıktı dizini adı geçersiz: {out_dir}")
    try:
        if out_dir.is_symlink():
            raise EnvError(f"çıktı yolu dizin değil: {out_dir.name or out_dir}")
        target = out_dir if out_dir.name else out_dir.resolve()
    except OSError as e:
        raise EnvError(
            f"çıktı dizini çözümlenemedi ({out_dir}): {type(e).__name__}: {e}"
        ) from e
    if not target.name or target.name in (".", ".."):
        raise EnvError(f"çıktı dizini adı geçersiz: {out_dir}")
    parent = target.parent
    return target, parent / f".{target.name}.yazim", parent / f".{target.name}.eski"


def write_outputs(out_dir: Path, files: dict[str, bytes]) -> None:
    """Küme olarak atomik yazım: geçici dizine yazar ve yer değiştirir."""
    out_dir, tmp, old = _resolve_out_paths(out_dir)
    try:
        if os.path.lexists(out_dir):
            if not out_dir.is_dir() or out_dir.is_symlink():
                raise EnvError(f"çıktı yolu dizin değil: {out_dir.name}")
            extra = sorted(
                p.name for p in out_dir.iterdir()
                if p.name not in OUTPUTS or p.is_symlink() or not p.is_file()
            )
            if extra:
                raise EnvError(f"çıktı dizininde beklenmeyen girdi: {extra}")
        if os.path.lexists(tmp):
            raise EnvError(f"önceki yazımdan kalıntı var: {tmp.name} (elle silin)")
        if os.path.lexists(old):
            if not os.path.lexists(out_dir):
                raise EnvError(
                    f"önceki yazımdan yedek kalıntı var: {old.name} ({out_dir.name} yok; "
                    f"son iyi kopya {old.name} içinde, silmeyin, {out_dir.name} olarak geri taşıyın)"
                )
            raise EnvError(f"önceki yazımdan kalıntı var: {old.name} (elle silin)")
        out_dir.parent.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise EnvError(
            f"çıktı dizini hazırlanamadı ({out_dir.name}): {type(e).__name__}: {e}"
        ) from e
    try:
        tmp.mkdir()
        for name in OUTPUTS:
            (tmp / name).write_bytes(files[name])
        if os.path.lexists(out_dir):
            os.replace(out_dir, old)
        os.replace(tmp, out_dir)
    except BaseException as exc:
        shutil.rmtree(tmp, ignore_errors=True)
        try:
            needs_rollback = os.path.lexists(old) and not os.path.lexists(out_dir)
        except OSError as st_exc:
            needs_rollback = False
            rb_err: Optional[OSError] = st_exc
        else:
            rb_err = None
        if needs_rollback:
            try:
                os.replace(old, out_dir)
            except OSError as rb_exc:
                rb_err = rb_exc
        if rb_err is not None:
            if not isinstance(exc, Exception):
                _emit_err(
                    f"HATA (ortam): kesinti sonrası geri alma başarısız "
                    f"({type(rb_err).__name__}: {rb_err}); önceki çıktı {old.name} içinde"
                )
                raise
            if not isinstance(exc, OSError):
                try:
                    traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)
                except (OSError, UnicodeError):
                    pass
            raise _WriteEnvError(
                f"yazılırken {type(exc).__name__}: {exc}; geri alma da başarısız "
                f"({type(rb_err).__name__}: {rb_err}), önceki çıktı {old.name} içinde"
            ) from exc
        raise
    if os.path.lexists(old):
        try:
            shutil.rmtree(old)
        except OSError as e:
            raise _WriteEnvError(
                f"çıktılar yazıldı ancak yedek kalıntı silinemedi ({old.name}): "
                f"{type(e).__name__}: {e}"
            ) from e


def _emit_stream(stream: TextIO, text: str) -> None:
    stream.flush()
    buf = getattr(stream, "buffer", None)
    if buf is not None:
        buf.write(text.encode("utf-8"))
        buf.flush()
    else:
        stream.write(text)
        stream.flush()


def _emit(text: str) -> None:
    _emit_stream(sys.stdout, text)


def _emit_err(line: str) -> None:
    payload = f"{line}\n"
    try:
        _emit_stream(sys.stderr, payload)
    except (OSError, UnicodeError):
        safe = payload.encode("ascii", "backslashreplace").decode("ascii")
        try:
            sys.stderr.write(safe)
            sys.stderr.flush()
        except OSError:
            pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    stage = ["okuma"]
    try:
        return _main(argv, stage)
    except Exception:
        try:
            traceback.print_exc()
        except (OSError, UnicodeError):
            pass
        where = {"okuma": "hiçbir şey yazılmadı",
                 "yazma": "çıktı dizini yarım olabilir",
                 "özet": "çıktılar tam yazıldı, yalnız konsol özeti basılamadı"}[stage[0]]
        _emit_err(f"HATA (ortam): beklenmeyen istisna ({stage[0]} aşaması); {where}")
        return 3


def _main(argv: Optional[Sequence[str]], stage: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--usable", type=Path, default=ROOT / "data" / "scan" / "usable32.txt")
    ap.add_argument("--coverage", type=Path, default=ROOT / "data" / "payloads" / "payload_coverage.tsv")
    ap.add_argument("--manifest", type=Path, default=ROOT / "data" / "variants" / "accepted" / "manifest.json")
    ap.add_argument("--ov-patches", type=Path,
                    default=ROOT / "data" / "results" / "oracle_validity" / "patches.tsv")
    ap.add_argument("--ov-meta", type=Path,
                    default=ROOT / "data" / "results" / "oracle_validity" / "meta.tsv")
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "results" / "mutation_coverage")
    args = ap.parse_args(argv)
    try:
        files = build(args.usable, args.coverage, args.manifest, args.ov_patches, args.ov_meta)
    except InputError as e:
        _emit_err(f"HATA (girdi): {e}; hiçbir şey yazılmadı")
        return 2
    except EnvError as e:
        _emit_err(f"HATA (ortam): {e}; hiçbir şey yazılmadı")
        return 3
    except OSError as e:
        _emit_err(f"HATA (ortam): okunamadı: {type(e).__name__}: {e}; hiçbir şey yazılmadı")
        return 3
    stage[0] = "yazma"
    try:
        write_outputs(args.out, files)
    except _WriteEnvError as e:
        _emit_err(f"HATA (ortam): {e}")
        return 3
    except EnvError as e:
        _emit_err(f"HATA (ortam): {e}; hiçbir şey yazılmadı")
        return 3
    except OSError as e:
        try:
            _, tmp_path, _ = _resolve_out_paths(args.out)
            tmp_note = (f"geçici dizin silinemedi ({tmp_path.name})"
                        if os.path.lexists(tmp_path) else "geçici dizin silindi")
        except (EnvError, OSError):
            tmp_note = "geçici dizin durumu bilinmiyor"
        _emit_err(f"HATA (ortam): yazılırken {type(e).__name__}: {e}; {tmp_note}, önceki "
                  f"çıktı (varsa) yerinde")
        return 3
    stage[0] = "özet"
    m = dict(row.split("\t") for row in files["meta.tsv"].decode("utf-8").splitlines()[1:])
    summary = (
        f"kapsam: toplam {m['toplam_ornek']}, uygulanabilir {m['uygulanabilir']} "
        f"(etkin_pgs {m['etkin_pgs_ornek']}, yalniz_identity {m['yalniz_identity_ornek']}), "
        f"kismen {m['kismen']}, uygulanamaz {m['uygulanamaz']}\n"
        f"yazıldı: {', '.join(OUTPUTS)}\n"
    )
    try:
        _emit(summary)
    except (OSError, UnicodeError) as e:
        _emit_err(f"UYARI: konsol özeti basılamadı: {type(e).__name__}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
