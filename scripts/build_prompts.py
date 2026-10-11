"""Baseline (doğrudan prompt) istemlerini üretir.

Girdi : data/export/export.jsonl      (scripts/export_workspaces.py çıktısı)
        data/advisories/<id>.json     (scripts/fetch_advisories.py çıktısı)
Çıktı : data/prompts/baseline_direct_v1.jsonl   (Kaggle Dataset olarak yüklenir)

Token sayımı Qwen2.5-Coder'ın gerçek tokenizer'ı ile yapılır (tokenizers kütüphanesi).
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegis import prompting as P  # noqa: E402

TOKENIZER_URL = (
    "https://huggingface.co/Qwen/Qwen2.5-Coder-32B-Instruct-AWQ/resolve/main/tokenizer.json"
)
CONTEXT_LEN = 8192       # Kaggle'da vLLM max_model_len
MAX_NEW_TOKENS = 1536    # çıktı payı
TEMPLATE_OVERHEAD = 40   # sohbet şablonu özel token payı (tahmin)


def load_tokenizer(path: Path):
    from tokenizers import Tokenizer

    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        urllib.request.urlretrieve(TOKENIZER_URL, path)
    return Tokenizer.from_file(str(path))


def advisory_info(vuln_id: str) -> tuple[list[str], str]:
    p = ROOT / "data" / "advisories" / f"{vuln_id}.json"
    if not p.exists():
        return [], ""
    rec = json.loads(p.read_text(encoding="utf-8"))
    cwes = sorted(set((rec.get("database_specific") or {}).get("cwe_ids") or []))
    summary = (rec.get("summary") or "").strip()
    if not summary:  # bazı kayıtlarda yalnızca 'details' var (ör. CVE-2018-7753)
        summary = " ".join((rec.get("details") or "").split())[:800]
    return cwes, summary


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--export", type=Path, default=ROOT / "data" / "export" / "export.jsonl")
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "prompts" / f"baseline_{P.PROMPT_VERSION.replace('-', '_')}.jsonl")
    ap.add_argument("--only", help="yalnızca bu vuln_id'ler (virgülle)")
    args = ap.parse_args()

    tok = load_tokenizer(ROOT / "data" / "tokenizer" / "tokenizer.json")
    count = lambda s: len(tok.encode(s).ids)  # noqa: E731
    sys_tokens = count(P.SYSTEM_PROMPT)
    only = set(args.only.split(",")) if args.only else None

    args.out.parent.mkdir(parents=True, exist_ok=True)
    stats: Counter = Counter()
    skipped: list[tuple[str, str]] = []
    over: list[str] = []
    n = 0
    with open(args.out, "w", encoding="utf-8") as out:
        for line in open(args.export, encoding="utf-8"):
            rec = json.loads(line)
            vid = rec["vuln_id"]
            if only and vid not in only:
                continue
            if not rec["files"]:
                skipped.append((vid, "zafiyetli surumde degisen kaynak dosya yok"))
                continue
            cwes, summary = advisory_info(vid)
            # Bütçe: bağlam - çıktı payı - sistem istemi - sabit metin payı
            fixed = count(P.build_user_prompt(vid, cwes, summary, []))
            budget = CONTEXT_LEN - MAX_NEW_TOKENS - sys_tokens - fixed - TEMPLATE_OVERHEAD
            strategy, excerpts = P.select_context(rec["files"], budget, count)
            if strategy == "empty":
                skipped.append((vid, "hata konumu bilgisi yok ve dosya cok buyuk"))
                continue
            user = P.build_user_prompt(vid, cwes, summary, excerpts)
            est = sys_tokens + count(user) + TEMPLATE_OVERHEAD
            if est + MAX_NEW_TOKENS > CONTEXT_LEN:
                over.append(vid)
            stats[strategy] += 1
            out.write(json.dumps({
                "vuln_id": vid,
                "prompt_version": P.PROMPT_VERSION,
                "context_strategy": strategy,
                "context": [[x.path, x.start, x.end] for x in excerpts],
                "est_prompt_tokens": est,
                "max_new_tokens": MAX_NEW_TOKENS,
                "messages": [
                    {"role": "system", "content": P.SYSTEM_PROMPT},
                    {"role": "user", "content": user},
                ],
            }, ensure_ascii=False) + "\n")
            n += 1

    print(f"yazilan istem: {n} -> {args.out}")
    print("strateji dagilimi:", dict(stats))
    print(f"atlanan: {len(skipped)}")
    for vid, why in skipped:
        print(f"  {vid}: {why}")
    if over:
        print(f"UYARI: {len(over)} istem bagliga sigmiyor olabilir: {over}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
