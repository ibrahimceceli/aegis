"""Aday düğümlerin ve örnek sorgularının embedding'lerini yazar (Hafta 7 iş 2).

Girdi : data/results/evidence_candidates/ candidates.tsv, meta.tsv, summary.tsv
            (build_evidence_candidates.py)
        data/graphs/summary.tsv ve data/graphs/<vuln_id>.json (build_codegraph.py)
        data/src/manifest.tsv ve data/src/<vuln_id>/<path> (yalnız test dışı satırlar)
        data/advisories/<vuln_id>.json (build_prompts.advisory_info ile)
        data/prompts/baseline_<PROMPT_VERSION>.jsonl (yalnız sorgu metninin denetimi)
        data/models/unixcoder-base/ (yerel model; indirilmez)
Çıktı : data/embeddings/unixcoder-base/<vuln_id>.npy ve query.npy (git dışı)
        data/results/evidence_embeddings/ similarity.tsv, summary.tsv, meta.tsv (izlenir)

Metin, kesme, gruplama ve normalizasyon kuralları aegis/evidence_embed.py belgesindedir.
Girdi kimlikleri UniXcoder'ın resmî kullanımı gibidir (microsoft/CodeBERT
UniXcoder/unixcoder.py, tokenize(mode="<encoder-only>")):
[cls, <encoder-only>, sep] + içerik[:MAX_TOKENS - 4] + [sep]. <encoder-only> metne
eklenmez (tokenizer onu parçalara böler); kimliği convert_tokens_to_ids ile alınır,
ENCODER_ONLY_ID değilse ya da unk ise durulur. Havuzlama bütün belirteçler (özel
tokenlar dahil) üzerinde attention mask'li ortalama, sonra L2.
Model MODEL_NAME, yalnız yerel dizinden (local_files_only, HF_HUB_OFFLINE=1,
TRANSFORMERS_OFFLINE=1), trust_remote_code yok. Ortalama havuzlama attention mask ile,
L2 normalizasyonu. CPU, torch.set_num_threads(N_THREADS), torch.manual_seed(SEED),
torch.use_deterministic_algorithms(True), model.eval() ve torch.no_grad(). torch,
transformers ve tokenizers yalnız load_unixcoder içinde import edilir.
DB, varyant, payload_expr, resmî düzeltme ve exploit testi okunmaz; manifestin
is_test=1 satırlarının dosyaları açılmaz.

Denetimler (hepsi modelden önce; biri tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  1. İş 1: candidates.tsv başlığı evidence_candidates.CANDIDATE_COLUMNS; meta.tsv'nin
     graph_summary_sha256'sı gerçek graphs/summary.tsv'ninki; codegraph_sha256'sı
     içe aktarılan aegis/codegraph.py'ninki (düğüm metni aynı kodla yeniden kurulur);
     n_samples ve n_candidates gerçek sayılar. Üç dosyanın sha256'sı meta'ya yazılır.
  2. Graflar: her örneğin <vuln_id>.json'u var, sha256'sı summary.tsv'deki json_sha256,
     meta.codegraph_sha256'sı iş 1'inki. Örnek kümeleri (graf summary, candidates.tsv)
     aynı; her örnekte candidates.tsv'nin düğüm kümesi grafın düğüm kümesi.
  3. Kaynak: manifestin test dışı satırları; her dosya okunur, sha256'sı manifestle
     aynı (build_codegraph.load_files); örneğin manifest_digest'i grafın meta'sındaki.
     Dosyadan yeniden kurulan düğümler (kimlik, tür, başlangıç, bitiş, imza) grafınkiyle
     aynı.
  4. Advisory: dosyanın sha256'sı (yoksa "absent") meta'ya; sorgu metni istem
     dosyasındaki o örneğin kullanıcı mesajındaki aralıkla aynı (EE.prompt_has_query) (istemde yoksa ya
     da farklıysa durur).
  5. Model: dizin var; gizli olmayan dosya kümesi MODEL_SHA256'nın anahtarları, her
     dosyanın sha256'sı sabitteki; MODEL_REVISION boş değil. Model yoksa ağdan
     indirilmez. --print-model-sha yerel dizinin sha'larını sabite yapıştırmak için
     yazar (çıktı yazmaz).
  6. Embedding dizininde örnek kümesinde olmayan eski <vuln_id>.npy yoksa (sessizce
     silinmez).
config.max_position_embeddings MAX_POSITIONS değilse de çıkış kodu 2.

similarity.tsv: başlık + SIM_COLUMNS; candidates.tsv'nin satır sırası. sim_query
                düğüm ve sorgu vektörünün kosinüsü (float32 vektörler, repr(float));
                truncated 0/1; n_tokens özel tokenlar hariç kesmeden önceki uzunluk.
<vuln_id>.npy : (düğüm, boyut) float32, satır sırası candidates.tsv'deki o örneğin sırası.
query.npy     : (örnek, boyut) float32, satır sırası vuln_id (summary.tsv sırası).
summary.tsv   : scope, key, numerator, denominator; örnekler vuln_id sırasıyla, sonra ALL:
                  nodes;truncated   kesilen düğüm / düğüm
                  tokens;cut        atılan içerik tokenı / içerik tokenı (düğümler)
                  query;truncated   kesilen sorgu / 1
meta.tsv      : key, value (girdi, kod, model dosyası ve .npy sha256'ları, sürümler, sabitler).
Hepsi UTF-8, LF; zaman damgası ve makine yolu yok; iki koşu bayt bayt aynı olmalıdır.
Yazım dosya başına geçici dosya + os.replace; önce .npy'ler, sonra sonuç dosyaları.

--compare PREV_OUT --compare-emb PREV_EMB: model çalıştırmaz; --out/--emb'deki çıktıları
öncekilerle karşılaştırır. Bütün dosyalar bayt bayt aynıysa çıkış 0. Değilse farklı
dosyaları, similarity.tsv'de en büyük |sim_query| farkını, .npy'lerde en büyük
1 - kosinüs(önceki, şimdiki) değerini ve örnek başına sıralama (ranking) aynılığını
yazar, COMPARE_TOL (1e-6) eşiğinin içinde olup olmadığını söyler; çıkış 1.

Kullanım:
    python scripts/embed_candidates.py --print-model-sha
    python scripts/embed_candidates.py
    python scripts/embed_candidates.py --out /tmp/r2 --emb /tmp/e2 \\
        --compare data/results/evidence_embeddings --compare-emb data/embeddings/unixcoder-base
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import sys
from pathlib import Path
from typing import Callable, Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import codegraph as G  # noqa: E402
from aegis import evidence_candidates as EC  # noqa: E402
from aegis import evidence_embed as EE  # noqa: E402
from aegis import prompting as P  # noqa: E402


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


FP = _load("find_taint_paths")
BP = _load("build_prompts")
MT = FP.MT
BC = MT.BC

InputError = FP.InputError
sha256_bytes = FP.sha256_bytes
write_atomic = FP.write_atomic
read_tsv = FP.read_tsv
table_tsv = FP.table_tsv

MODEL_NAME = "microsoft/unixcoder-base"
# Hugging Face commit'i ve dosya sha256'ları: model indirildikten sonra ana oturumda
# --print-model-sha çıktısından sabitlenir. Boşken koşu denetim 5'te durur.
MODEL_REVISION = "5604afdc964f6c53782a6813140ade5216b99006"
MODEL_SHA256: dict[str, str] = {
    "config.json": "a7c07558348da020fb6055541fd593f21a6f0142a398da17bc452d50d3aef927",
    "merges.txt": "3b84414c9f8804a621da0fd4bfe77104ef536c350baaaf3c99003356b0cc85f4",
    "pytorch_model.bin": "6732b60037b086557e4c731c3748c99b4fec735d9ffe3c4c70061fd142e6b9d9",
    "special_tokens_map.json": "c611b1f7d416eb001ee4f293d903ea8c88e703463f1d403f1866a0352743fd00",
    "tokenizer_config.json": "44b6e7a4fd703a619b6f8c297a8799f71ac14fdcb7f2d1ad8d8211649abed5e4",
    "vocab.json": "81c76e8f61bb1df102044d9b3d72070e3b2ac4d484b087ecb23b8633d6874f4b",
}
MAX_POSITIONS = 1026  # RoBERTa: 1 024 konum + padding_idx ofseti 2
MAX_TOKENS = 1024     # özel tokenlar dahil; içerik en çok 1 020
ENCODER_ONLY_TOKEN = "<encoder-only>"
ENCODER_ONLY_ID = 6
N_THREADS = 4
SEED = 0
BATCH_MAX = 16
COMPARE_TOL = 1e-6
SIM_COLUMNS = ("vuln_id", "node_id", "sim_query", "truncated", "n_tokens")
RESULT_FILES = ("similarity.tsv", "summary.tsv", "meta.tsv")
QUERY_NPY = "query.npy"

# load(model_dir) -> (tokenizer, encoder, info); info meta'ya yazılan sürümler vb.
Loader = Callable[[Path], tuple]


def load_unixcoder(model_dir: Path) -> tuple:
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["TRANSFORMERS_OFFLINE"] = "1"
    import tokenizers
    import torch
    import transformers
    from transformers import AutoModel, AutoTokenizer

    transformers.logging.set_verbosity_error()  # uzun metin uyarısı: kesme elle yapılır
    torch.set_num_threads(N_THREADS)
    try:
        torch.set_num_interop_threads(1)
    except RuntimeError:  # yalnız ilk paralel işten önce ayarlanabilir
        pass
    torch.manual_seed(SEED)
    torch.use_deterministic_algorithms(True)
    tok = AutoTokenizer.from_pretrained(str(model_dir), local_files_only=True,
                                        trust_remote_code=False)
    model = AutoModel.from_pretrained(str(model_dir), local_files_only=True,
                                      trust_remote_code=False)
    model.eval()
    if model.config.max_position_embeddings != MAX_POSITIONS:
        raise InputError(f"max_position_embeddings {model.config.max_position_embeddings} "
                         f"!= {MAX_POSITIONS}")

    enc_only = tok.convert_tokens_to_ids(ENCODER_ONLY_TOKEN)
    if enc_only != ENCODER_ONLY_ID or enc_only == tok.unk_token_id:
        raise InputError(f"{ENCODER_ONLY_TOKEN} kimliği {enc_only} (beklenen {ENCODER_ONLY_ID})")
    cls_id, sep_id = tok.cls_token_id, tok.sep_token_id

    class Tok:
        @staticmethod
        def encode(text: str) -> list[int]:
            return tok(text, add_special_tokens=False)["input_ids"]

        @staticmethod
        def wrap(ids: list[int]) -> list[int]:
            return [cls_id, enc_only, sep_id] + list(ids) + [sep_id]

    def encoder(batch: list[list[int]]) -> list[list[float]]:
        ids = torch.tensor(batch, dtype=torch.long)
        mask = torch.ones_like(ids)
        with torch.no_grad():
            h = model(input_ids=ids, attention_mask=mask).last_hidden_state
            m = mask.unsqueeze(-1).to(h.dtype)
            pooled = (h * m).sum(dim=1) / m.sum(dim=1)
        return pooled.tolist()

    info = {
        "torch_version": torch.__version__,
        "transformers_version": transformers.__version__,
        "tokenizers_version": tokenizers.__version__,
        "tokenizer_class": type(tok).__name__,
        "model_class": type(model).__name__,
        "torch_num_threads": torch.get_num_threads(),
        "torch_deterministic": int(torch.are_deterministic_algorithms_enabled()),
    }
    return Tok(), encoder, info


def model_files(model_dir: Path) -> dict[str, str]:
    """Gizli olmayan dosyalar (POSIX göreli yol -> sha256), yol sırasıyla."""
    out = {}
    for p in sorted(model_dir.rglob("*")):
        rel = p.relative_to(model_dir)
        if p.is_file() and not any(part.startswith(".") for part in rel.parts):
            out[rel.as_posix()] = sha256_bytes(p.read_bytes())
    return out


def check_model(model_dir: Path, expected: dict[str, str], revision: str) -> dict[str, str]:
    if not model_dir.is_dir():
        raise InputError(f"model yok: {model_dir} (indirilmez; {MODEL_NAME} dosyalarını "
                         f"bu dizine koyun)")
    if not expected or not revision:
        raise InputError("MODEL_SHA256 / MODEL_REVISION sabitlenmemiş "
                         "(--print-model-sha çıktısını betiğe yazın)")
    got = model_files(model_dir)
    if set(got) != set(expected):
        raise InputError(f"model dosya kümesi farklı: fazla {sorted(set(got) - set(expected))}, "
                         f"eksik {sorted(set(expected) - set(got))}")
    bad = sorted(k for k in got if got[k] != expected[k])
    if bad:
        raise InputError(f"model dosyası sha256'sı farklı: {', '.join(bad)}")
    return got


def read_meta(path: Path, required: Sequence[str], label: str) -> dict[str, str]:
    header, rows = read_tsv(path)
    if header != ["key", "value"]:
        raise InputError(f"{label} meta başlığı beklenmiyor: {header}")
    meta = {r["key"]: r["value"] for r in rows}
    for k in required:
        if not meta.get(k):
            raise InputError(f"{label} meta'sında {k} yok")
    return meta


def expect(label: str, recorded, actual) -> None:
    if str(recorded) != str(actual):
        raise InputError(f"{label} farklı: kayıtlı {recorded} != gerçek {actual}")


def read_prompts(path: Path) -> dict[str, str]:
    if not path.is_file():
        raise InputError(f"istem dosyası yok: {path}")
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        users = [m["content"] for m in rec["messages"] if m["role"] == "user"]
        if len(users) != 1 or rec["vuln_id"] in out:
            raise InputError(f"istem dosyasında beklenmeyen kayıt: {rec['vuln_id']}")
        out[rec["vuln_id"]] = users[0]
    return out


def sample_texts(vid: str, graph: dict, files: list[tuple[str, bytes]],
                 node_ids: Sequence[str]) -> list[str]:
    """candidates.tsv sırasıyla düğüm metinleri; dosyadan kurulan düğümler grafla denetlenir."""
    gnodes = {n["id"]: n for n in graph["nodes"]}
    paths = {gnodes[nid]["path"] for nid in node_ids}
    own: dict[str, str] = {}
    for path, source in files:
        if path not in paths:
            continue
        nodes, texts = EE.own_texts(path, source)
        want = {k: (n["kind"], n["start"], n["end"], n["signature"])
                for k, n in gnodes.items() if n["path"] == path}
        got = {n.id: (n.kind, n.start, n.end, n.signature) for n in nodes}
        if want != got:
            raise InputError(f"{vid}: {path} düğümleri grafla tutmuyor")
        own.update(texts)
    out = []
    for nid in node_ids:
        n = gnodes[nid]
        if nid not in own:
            raise InputError(f"{vid}: {nid} için kaynak dosyası yok")
        out.append(EE.node_text(n["kind"], n["path"], n["qualname"], n["signature"], own[nid]))
    return out


def compare(cur_out: Path, cur_emb: Path, prev_out: Path, prev_emb: Path) -> int:
    pairs = [(f, cur_out / f, prev_out / f) for f in RESULT_FILES]
    npys = sorted({p.name for d in (cur_emb, prev_emb) if d.is_dir() for p in d.glob("*.npy")})
    pairs += [(f, cur_emb / f, prev_emb / f) for f in npys]
    differ = []
    for name, a, b in pairs:
        if not a.is_file() or not b.is_file():
            print(f"  {name}: bir tarafta yok")
            differ.append(name)
        elif a.read_bytes() != b.read_bytes():
            differ.append(name)
    if not differ:
        print(f"{len(pairs)} dosya bayt bayt aynı")
        return 0
    print(f"bayt farkı: {len(differ)}/{len(pairs)} dosya: {', '.join(differ)}")
    worst_sim, worst_vec, same_rank, n_rank, ok = 0.0, 0.0, 0, 0, True
    sa, sb = cur_out / "similarity.tsv", prev_out / "similarity.tsv"
    if sa.is_file() and sb.is_file():
        ra, rb = read_tsv(sa)[1], read_tsv(sb)[1]
        ka = {(r["vuln_id"], r["node_id"]): float(r["sim_query"]) for r in ra}
        kb = {(r["vuln_id"], r["node_id"]): float(r["sim_query"]) for r in rb}
        if set(ka) != set(kb):
            print("  similarity.tsv: düğüm kümeleri farklı")
            ok = False
        else:
            worst_sim = max((abs(ka[k] - kb[k]) for k in ka), default=0.0)
            for vid in sorted({k[0] for k in ka}):
                n_rank += 1
                ga = {k[1]: v for k, v in ka.items() if k[0] == vid}
                gb = {k[1]: v for k, v in kb.items() if k[0] == vid}
                same_rank += EE.ranking(ga) == EE.ranking(gb)
    for name in npys:
        a, b = cur_emb / name, prev_emb / name
        if not a.is_file() or not b.is_file():
            ok = False
            continue
        (sha_, va), (shb, vb) = EE.read_npy(a.read_bytes()), EE.read_npy(b.read_bytes())
        if sha_ != shb:
            print(f"  {name}: boyut farklı {sha_} != {shb}")
            ok = False
            continue
        for u, v in zip(va, vb):
            worst_vec = max(worst_vec, 1.0 - EE.cosine(u, v))
    within = ok and worst_sim <= COMPARE_TOL and worst_vec <= COMPARE_TOL and same_rank == n_rank
    print(f"  en büyük |sim_query| farkı {worst_sim!r}; en büyük 1-kosinüs (vektör) {worst_vec!r}")
    print(f"  sıralama aynı: {same_rank}/{n_rank} örnek")
    print(f"  eşik {COMPARE_TOL}: {'içinde' if within else 'DIŞINDA'}")
    return 1


def main(argv: Optional[Sequence[str]] = None,
         expected_model_sha: Optional[dict[str, str]] = None,
         model_revision: str = MODEL_REVISION,
         loader: Loader = load_unixcoder) -> int:
    expected_model_sha = MODEL_SHA256 if expected_model_sha is None else expected_model_sha
    data = ROOT / "data"
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--candidates", type=Path, default=data / "results" / "evidence_candidates")
    ap.add_argument("--graphs", type=Path, default=data / "graphs")
    ap.add_argument("--src", type=Path, default=data / "src")
    ap.add_argument("--prompts", type=Path, default=data / "prompts" /
                    f"baseline_{P.PROMPT_VERSION.replace('-', '_')}.jsonl")
    ap.add_argument("--model", type=Path, default=data / "models" / "unixcoder-base")
    ap.add_argument("--emb", type=Path, default=data / "embeddings" / "unixcoder-base")
    ap.add_argument("--out", type=Path, default=data / "results" / "evidence_embeddings")
    ap.add_argument("--compare", type=Path, metavar="PREV_OUT")
    ap.add_argument("--compare-emb", type=Path, metavar="PREV_EMB")
    ap.add_argument("--print-model-sha", action="store_true")
    args = ap.parse_args(argv)

    if args.print_model_sha:
        if not args.model.is_dir():
            print(f"HATA: model yok: {args.model}", file=sys.stderr)
            return 2
        print("MODEL_SHA256 = {")
        for k, v in model_files(args.model).items():
            print(f'    "{k}": "{v}",')
        print("}")
        return 0
    if args.compare is not None:
        if args.compare_emb is None:
            ap.error("--compare için --compare-emb gerekli")
        return compare(args.out, args.emb, args.compare, args.compare_emb)

    c = args.candidates
    try:
        try:
            files = {"candidates": c / "candidates.tsv", "candidates_meta": c / "meta.tsv",
                     "candidates_summary": c / "summary.tsv",
                     "graph_summary": args.graphs / "summary.tsv",
                     "manifest": args.src / "manifest.tsv", "prompts": args.prompts}
            for f in files.values():
                if not f.is_file():
                    raise InputError(f"dosya yok: {f}")
            sha = {k: sha256_bytes(f.read_bytes()) for k, f in files.items()}

            cheader, crows = read_tsv(files["candidates"])
            if tuple(cheader) != EC.CANDIDATE_COLUMNS:
                raise InputError(f"candidates.tsv başlığı beklenmiyor: {cheader}")
            cmeta = read_meta(files["candidates_meta"], ("graph_summary_sha256",
                                                         "codegraph_sha256", "n_samples",
                                                         "n_candidates"), "iş 1")
            codegraph_sha = sha256_bytes(Path(G.__file__).read_bytes())
            expect("iş 1 graf summary sha256'sı", cmeta["graph_summary_sha256"],
                   sha["graph_summary"])
            expect("iş 1 codegraph sha256'sı (içe aktarılan aegis/codegraph.py)",
                   cmeta["codegraph_sha256"], codegraph_sha)
            expect("iş 1 n_candidates", cmeta["n_candidates"], len(crows))

            summary = MT.read_graph_summary(args.graphs)
            by_vid: dict[str, list[str]] = {}
            for r in crows:
                by_vid.setdefault(r["vuln_id"], []).append(r["node_id"])
            if set(by_vid) != set(summary) or not summary:
                raise InputError(f"örnek kümeleri farklı: graf summary={len(summary)}, "
                                 f"candidates.tsv={len(by_vid)}")
            expect("iş 1 n_samples", cmeta["n_samples"], len(summary))
            graphs = FP.load_graphs(args.graphs, summary, cmeta["codegraph_sha256"])
            for vid, ids in by_vid.items():
                if len(set(ids)) != len(ids) or set(ids) != {n["id"] for n in graphs[vid]["nodes"]}:
                    raise InputError(f"{vid}: candidates.tsv düğümleri grafla tutmuyor")

            manifest = BC.read_manifest(args.src)
            missing = sorted(set(summary) - set(manifest))
            if missing:
                raise InputError(f"manifestte olmayan örnek: {', '.join(missing)}")
            rows = {vid: manifest[vid] for vid in summary}
            for vid in summary:
                expect(f"{vid} manifest_digest", graphs[vid]["meta"]["manifest_digest"],
                       BC.manifest_digest(rows[vid]))
            sources = BC.load_files(args.src, rows)
            texts = {vid: sample_texts(vid, graphs[vid], sources[vid], by_vid[vid])
                     for vid in summary}
            src_digest = sha256_bytes("".join(
                f"{vid}\t{r['path']}\t{r['sha256']}\n" for vid in summary for r in rows[vid]
            ).encode("utf-8"))

            prompts = read_prompts(args.prompts)
            queries, adv_sha = {}, {}
            for vid in summary:
                ap_ = BP.ROOT / "data" / "advisories" / f"{vid}.json"  # advisory_info'nun yolu
                adv_sha[vid] = sha256_bytes(ap_.read_bytes()) if ap_.is_file() else "absent"
                q = EE.query_text(vid, *BP.advisory_info(vid))
                if vid not in prompts:
                    raise InputError(f"{vid}: istem dosyasında yok")
                if not EE.prompt_has_query(prompts[vid], vid, q):
                    raise InputError(f"{vid}: sorgu metni istemdekiyle aynı değil")
                queries[vid] = q
            adv_digest = sha256_bytes("".join(f"{v}\t{s}\n" for v, s in adv_sha.items())
                                      .encode("utf-8"))

            msha = check_model(args.model, expected_model_sha, model_revision)
            if args.emb.is_dir():
                stale = sorted(p.name for p in args.emb.glob("*.npy")
                               if p.name != QUERY_NPY and p.stem not in summary)
                if stale:
                    raise InputError(f"embedding dizininde örnek kümesinde olmayan eski "
                                     f"dosya(lar): {', '.join(stale)}")
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as e:
            raise InputError(f"girdi alanı eksik ya da yanlış türde: {e!r}") from e
        try:
            tok, encoder, info = loader(args.model)
        except ImportError as e:
            raise InputError(f"model yüklenemedi (paket yok): {e!r}") from e
    except InputError as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2

    vids = list(summary)
    qres = EE.embed_texts([queries[v] for v in vids], tok, encoder, MAX_TOKENS, BATCH_MAX)
    dim = len(qres[0][0])
    npy: dict[str, bytes] = {QUERY_NPY: EE.npy_bytes([r[0] for r in qres], dim)}
    sim_rows: list[list] = []
    srows: list[tuple] = []
    for i, vid in enumerate(vids):
        print(f"  {vid}: {len(texts[vid])} düğüm", file=sys.stderr)
        res = EE.embed_texts(texts[vid], tok, encoder, MAX_TOKENS, BATCH_MAX)
        if any(len(r[0]) != dim for r in res):
            print(f"HATA: {vid}: vektör boyutu sorgununkinden farklı", file=sys.stderr)
            return 2
        qv = qres[i][0]
        for nid, (vec, n_tok, cut) in zip(by_vid[vid], res):
            sim_rows.append([vid, nid, EC.fmt_float(EE.cosine(vec, qv)), int(cut > 0), n_tok])
        npy[f"{vid}.npy"] = EE.npy_bytes([r[0] for r in res], dim)
        srows += [(vid, "nodes;truncated", sum(r[2] > 0 for r in res), len(res)),
                  (vid, "query;truncated", int(qres[i][2] > 0), 1),
                  (vid, "tokens;cut", sum(r[2] for r in res), sum(r[1] for r in res))]
    srows += EE.total_rows(srows)

    meta = {f"{k}_sha256": v for k, v in sha.items()}
    meta.update({
        "sources_digest": src_digest,
        "advisories_digest": adv_digest,
        "n_advisories_absent": sum(s == "absent" for s in adv_sha.values()),
        "codegraph_sha256": codegraph_sha,
        "evidence_embed_sha256": sha256_bytes(Path(EE.__file__).read_bytes()),
        "prompting_sha256": sha256_bytes(Path(P.__file__).read_bytes()),
        "build_prompts_sha256": sha256_bytes((ROOT / "scripts" / "build_prompts.py").read_bytes()),
        "script_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "model_name": MODEL_NAME,
        "model_revision": model_revision,
    })
    meta.update({f"model_file_sha256;{k}": v for k, v in msha.items()})
    meta.update({"python_version": platform.python_version(), **info})
    meta.update({
        "n_threads": N_THREADS,
        "seed": SEED,
        "max_tokens": MAX_TOKENS,
        "max_positions": MAX_POSITIONS,
        "batch_max": BATCH_MAX,
        "input_format": "cls,<encoder-only>,sep,content,sep",
        "pooling": "mean_attention_mask",
        "normalization": "l2_float32",
        "truncation": "head",
        "dim": dim,
        "query_rows": "vuln_id",
        "n_samples": len(vids),
        "n_nodes": len(sim_rows),
        "n_truncated": sum(r[3] for r in sim_rows),
    })
    meta.update({f"npy_sha256;{k}": sha256_bytes(v) for k, v in sorted(npy.items())})

    args.emb.mkdir(parents=True, exist_ok=True)
    for name, blob in sorted(npy.items()):
        write_atomic(args.emb / name, blob)
    args.out.mkdir(parents=True, exist_ok=True)
    write_atomic(args.out / "similarity.tsv", table_tsv(SIM_COLUMNS, sim_rows))
    write_atomic(args.out / "summary.tsv", MT.summary_tsv(srows))
    write_atomic(args.out / "meta.tsv", MT.meta_tsv(meta))

    print(f"{len(vids)} örnek, {len(sim_rows)} düğüm, boyut {dim} -> {args.out}, {args.emb}")
    print(f"  kesilen düğüm {meta['n_truncated']}/{len(sim_rows)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
