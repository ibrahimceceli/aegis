"""Hafta 10 A1 salt-okunur kesif ajani ve Week 10 cikti dogrulayicisi.

Sozlesme: `data/results/rq2_rq3/CRITERIA.md` Bolum 4 (`w10-agent-a1-t0`) ve Bolum 3.2.
- Yalnizca `data/src/manifest.tsv` icindeki `is_test == "0"` izin listesinden okur.
- Yol traversal, mutlak yol, sembolik bag ve test/bilinmeyen yollari tek tip
  `"ERROR: forbidden or unknown path"` yanitiyla reddeder (dosya varligi sizdirilmaz).
- 3 belirlenimci salt-okunur arac: `list_files`, `search_code`, `read_file`.
- `max_steps = 8` (`t = 1..7` kesif veya erken `SEARCH/REPLACE`, `t = 8` araclar kapali).
- `CONTEXT_LEN = 8192`, `MAX_NEW_TOKENS = 1536`, istem tavani `<= 6656` token.
- `OfflineReplayGenerator` ve `aegis/pipeline.py` ile uyumlu cikti kaydi uretir.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import os
import re
import time
import tokenize
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any

from aegis.edits import parse_edits
from aegis.generator import canonical_messages_sha256, is_finite_real

MODEL_NAME = "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
EXPERIMENT_NAME = "w10-agent-a1-t0"
EXPERIMENT_NAME_P2 = "w10-agent-a1-t0-p2"
TOOL_CALL_PARSER_P2 = "p2-bare-json"
PROMPT_VERSION = "aegis-agent-a1-v1"
CONTEXT_STRATEGY = "agent-a1:steps8:b8192"
DEFAULT_PROVIDER = "kaggle-vllm"

TEMPERATURE = 0.0
TOP_P = 1.0
SEED = 0
N_SAMPLES = 1

CONTEXT_LEN = 8192
MAX_NEW_TOKENS = 1536
PROMPT_CEILING = CONTEXT_LEN - MAX_NEW_TOKENS  # 6656
TEMPLATE_OVERHEAD = 40

MAX_STEPS = 8
MAX_TOOL_CALLS = MAX_STEPS - 1  # 7

MAX_LIST_FILES = 200
MAX_SEARCH_MATCHES = 30
MAX_SEARCH_LINE_CHARS = 200
MAX_READ_LINES = 120
MAX_READ_CHARS = 1800

EXPECTED_VLLM_VERSION = "0.34.0"
VALID_FINISH_REASONS: frozenset[str] = frozenset({"stop", "length"})
FORBIDDEN_PATH_ERROR = "ERROR: forbidden or unknown path"

ALLOWED_TOOLS: tuple[str, ...] = ("list_files", "search_code", "read_file")
NAIVE_ARMS: dict[str, tuple[str, str, int, str]] = {
    "w10-loc-naive-t0": ("loc", "naive", 6000, "aegis_evidence_v1_loc_naive_b6000.jsonl"),
    "w10-taint-naive-t0": ("taint", "naive", 6000, "aegis_evidence_v1_taint_naive_b6000.jsonl"),
}
WEEK10_ARMS: tuple[str, ...] = (*NAIVE_ARMS.keys(), EXPERIMENT_NAME)
VALID_WEEK10_ARMS: tuple[str, ...] = (*WEEK10_ARMS, EXPERIMENT_NAME_P2)

A1_METRIC_KEYS: tuple[str, ...] = (
    "n_agent_steps",
    "n_tool_calls",
    "n_list_files",
    "n_search_code",
    "n_read_file",
    "n_invalid_tool_calls",
    "n_forbidden_path_attempts",
    "context_compacted",
    "step_prompt_tokens",
    "step_completion_tokens",
    "finish_reasons",
    "trajectory",
)

A1_SYSTEM_PROMPT = """You are a security engineer fixing a vulnerability in a Python project.
Make the smallest change that removes the vulnerability without breaking existing behavior.

You have read-only access to the repository through three tools (max 7 tool-calling steps; step 8 disables tools and requires your final patch):
1. list_files(prefix: str = "") -> sorted relative POSIX file paths (max 200).
2. search_code(query: str, path_prefix: str = "") -> deterministic plain-substring search matches as path:line_no: line_text (max 30 matches).
3. read_file(path: str, start_line: int, end_line: int) -> 1-based numbered lines (max 120 lines and max 1800 chars per call).

To call a tool, output ONLY a single <tool_call> block with JSON:
<tool_call>
{"name": "read_file", "arguments": {"path": "pkg/app.py", "start_line": 1, "end_line": 120}}
</tool_call>

When you have inspected the relevant code and are ready to fix the vulnerability, output ONLY edit blocks in exactly this format, with no other prose:

### FILE: path/relative/to/repo/root.py
<<<<<<< SEARCH
exact existing lines copied verbatim from files you read
=======
the replacement lines
>>>>>>> REPLACE

Rules:
- Emit at most ONE tool call per turn, OR output the final SEARCH/REPLACE edit blocks.
- SEARCH text must match the inspected source code exactly (including indentation) and be unique in the file.
- Use several small blocks if needed. Do not rewrite whole files.
- Only edit files you inspected via read_file."""

FORCED_FINAL_INSTRUCTION = (
    "No further tool calls are allowed. Based only on the files you have inspected so far, "
    "output ONLY SEARCH/REPLACE edit blocks now."
)

_TOOL_CALL_RE = re.compile(r"<tool_call>\s*(.*?)\s*</tool_call>", re.DOTALL)
_FILE_HDR_RE = re.compile(r"^\s*###\s*FILE:\s*(.+?)\s*$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

MessageCountFn = Callable[[Sequence[Mapping[str, str]]], int]


class A1Error(ValueError):
    """A1 kesif ajani veya Week 10 dogrulama hatasi."""


class A1ValidationError(A1Error):
    """Week 10 cikti paketi sozlesme hatasi."""


@dataclass(frozen=True)
class StepCompletion:
    """Tek bir model adimindan donen ham uretim sonucu."""

    text: str
    completion_tokens: int
    finish_reason: str
    prompt_tokens: int | None = None


StepGenerateFn = Callable[[list[dict[str, str]], int], StepCompletion]


@dataclass(frozen=True)
class ParsedToolCall:
    """Ayristirilmis yapilandirilmis arac cagrisi."""

    name: str
    arguments: dict[str, Any]
    bare_json: bool = False


def _decode_source_text(raw: bytes) -> str:
    """`aegis.generator._decode_source_text` ile ozdes kod cozme ve LF normalizasyonu."""
    try:
        enc, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        text = raw.decode(enc, errors="replace")
    except (SyntaxError, LookupError):
        text = raw.decode("utf-8", errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _validate_rel_posix(raw_path: str, *, allow_dot_slash_prefix: bool = False) -> str | None:
    """Goreli POSIX yolunu dogrular; guvensizse None doner."""
    if not isinstance(raw_path, str):
        return None
    s = raw_path.strip()
    if not s or "\x00" in s or "\\" in s:
        return None
    if allow_dot_slash_prefix:
        while s.startswith("./"):
            s = s[2:]
        if not s:
            return None
    if s.startswith("/"):
        return None
    parts = s.split("/")
    if len(parts[0]) >= 2 and parts[0][1] == ":" and parts[0][0].isalpha():
        return None
    if any(p in ("", ".", "..") for p in parts):
        return None
    return PurePosixPath(*parts).as_posix()


def _validate_prefix(raw_prefix: str) -> str | None:
    """`list_files` / `search_code` onekini dogrular; guvensizse None doner."""
    if not isinstance(raw_prefix, str):
        return None
    if raw_prefix == "":
        return ""
    s = raw_prefix.strip()
    if s == "":
        return ""
    if "\x00" in s or "\\" in s or s.startswith("/"):
        return None
    if s.startswith("./"):
        s = s[2:]
        if not s:
            return ""
    trailing_slash = s.endswith("/")
    body = s[:-1] if trailing_slash else s
    if not body:
        return None
    parts = body.split("/")
    if len(parts[0]) >= 2 and parts[0][1] == ":" and parts[0][0].isalpha():
        return None
    if any(p in ("", ".", "..") for p in parts):
        return None
    norm = PurePosixPath(*parts).as_posix()
    return f"{norm}/" if trailing_slash else norm


def _validate_vuln_id(vuln_id: str) -> str:
    if (
        not isinstance(vuln_id, str)
        or not vuln_id
        or vuln_id in (".", "..")
        or "/" in vuln_id
        or "\\" in vuln_id
        or ".." in vuln_id
        or "\x00" in vuln_id
        or any(ch.isspace() for ch in vuln_id)
    ):
        raise A1Error(f"Gecersiz vuln_id: {vuln_id!r}")
    return vuln_id


def _check_no_symlink_components(base_dir: Path, rel_posix: str) -> None:
    cur = base_dir
    for part in PurePosixPath(rel_posix).parts:
        cur = cur / part
        if cur.is_symlink():
            raise A1Error(f"Sembolik bag dosyasi veya dizini reddedildi: {rel_posix}")


def _write_atomic(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    with open(tmp, "wb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


class A1SourceRepo:
    """Yalnizca `is_test == "0"` izin listesindeki dosyalarla sinirli salt-okunur depo."""

    def __init__(self, vuln_id: str, files: Mapping[str, str]) -> None:
        self.vuln_id = _validate_vuln_id(vuln_id)
        norm_files: dict[str, str] = {}
        norm_lines: dict[str, list[str]] = {}
        for raw_path, content in files.items():
            norm = _validate_rel_posix(raw_path)
            if norm is None:
                raise A1Error(f"Gecersiz kaynak dosya yolu: {raw_path!r}")
            if not isinstance(content, str):
                raise A1Error(f"Kaynak icerigi str olmali ({norm})")
            if norm in norm_files:
                raise A1Error(f"Yinelenen kaynak yolu ({self.vuln_id}): {norm}")
            text = content.replace("\r\n", "\n").replace("\r", "\n")
            norm_files[norm] = text
            norm_lines[norm] = text.split("\n") if text != "" else []
        self._files = norm_files
        self._lines = norm_lines
        self._sorted_paths: tuple[str, ...] = tuple(sorted(norm_files))

    @classmethod
    def from_files(cls, vuln_id: str, files: Mapping[str, str]) -> A1SourceRepo:
        return cls(vuln_id, files)

    @classmethod
    def from_manifest(
        cls,
        vuln_id: str,
        manifest_path: Path | str,
        src_root: Path | str,
        *,
        require_prefix: Path | str | None = None,
    ) -> A1SourceRepo:
        """`data/src/manifest.tsv`'den yalniz `is_test == "0"` kaynaklari SHA-256 ile yukler."""
        vid = _validate_vuln_id(vuln_id)
        mpath = Path(manifest_path)
        sroot = Path(src_root)
        if mpath.is_symlink():
            raise A1Error(f"Manifest sembolik bag olamaz: {mpath}")
        if sroot.is_symlink():
            raise A1Error(f"Kaynak koku sembolik bag olamaz: {sroot}")
        if not mpath.is_file():
            raise A1Error(f"Manifest dosyasi bulunamadi: {mpath}")

        if require_prefix is not None:
            pref = Path(require_prefix).resolve()
            if not mpath.resolve().is_relative_to(pref):
                raise A1Error(f"Manifest izin verilen kok disinda: {mpath}")
            if not sroot.resolve().is_relative_to(pref):
                raise A1Error(f"Kaynak koku izin verilen kok disinda: {sroot}")

        case_dir_raw = sroot / vid
        if case_dir_raw.is_symlink():
            raise A1Error(f"Ornek kaynak dizini sembolik bag olamaz: {case_dir_raw}")
        sroot_resolved = sroot.resolve()
        case_dir = case_dir_raw.resolve()
        if case_dir == sroot_resolved or not case_dir.is_relative_to(sroot_resolved):
            raise A1Error(f"Gecersiz vuln_id dizini: {case_dir_raw}")
        if not case_dir.is_dir():
            raise A1Error(f"Kaynak dizini bulunamadi: {case_dir_raw}")

        files: dict[str, str] = {}
        seen_paths: set[str] = set()
        with open(mpath, encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f, delimiter="\t")
            required_cols = {"vuln_id", "path", "sha256", "is_test"}
            if not reader.fieldnames or not required_cols.issubset(set(reader.fieldnames)):
                raise A1Error(f"Manifest basligi eksik: {mpath}")
            for row in reader:
                if None in row or any(v is None for v in row.values()):
                    raise A1Error(f"Manifest satiri bozuk: {mpath}:{reader.line_num}")
                if row["vuln_id"] != vid:
                    continue
                rel = _validate_rel_posix(row["path"])
                if rel is None:
                    raise A1Error(f"Manifestte gecersiz dosya yolu ({vid}): {row['path']!r}")
                if rel in seen_paths:
                    raise A1Error(f"Manifestte yinelenen yol ({vid}): {rel}")
                seen_paths.add(rel)

                is_test = str(row["is_test"])
                if is_test not in ("0", "1"):
                    raise A1Error(f"Gecersiz is_test ({vid}/{rel}): {row['is_test']!r}")
                if is_test == "1":
                    # Kural 1 & 3: test dosyalari ASLA okunmaz ve izin listesine girmez.
                    continue

                _check_no_symlink_components(case_dir_raw, rel)
                disk_path = (case_dir_raw / rel).resolve()
                if not disk_path.is_relative_to(case_dir):
                    raise A1Error(f"Kaynak koku disina cikan yol: {rel}")
                if not disk_path.is_file():
                    raise A1Error(f"Manifestteki dosya diskte yok: {case_dir_raw / rel}")

                raw = disk_path.read_bytes()
                actual_sha = _sha256_bytes(raw)
                expected_sha = (row["sha256"] or "").strip().lower()
                if actual_sha != expected_sha:
                    raise A1Error(
                        f"SHA-256 uyusmazligi ({vid}/{rel}): beklenen={expected_sha}, disk={actual_sha}"
                    )
                files[rel] = _decode_source_text(raw)

        if not seen_paths:
            raise A1Error(f"Manifestte {vid!r} icin satir bulunamadi")
        return cls(vid, files)

    @property
    def paths(self) -> tuple[str, ...]:
        return self._sorted_paths

    @property
    def files(self) -> Mapping[str, str]:
        return MappingProxyType(self._files)

    def list_files(self, prefix: str = "") -> str:
        """Izin listesindeki goreli POSIX dosya yollarini sirali ve kirpilmis olarak doner."""
        norm_prefix = _validate_prefix(prefix)
        if norm_prefix is None:
            return FORBIDDEN_PATH_ERROR
        matched = [p for p in self._sorted_paths if p.startswith(norm_prefix)]
        if not matched:
            return "(no files matched)"
        if len(matched) <= MAX_LIST_FILES:
            return "\n".join(matched)
        shown = matched[:MAX_LIST_FILES]
        rem = len(matched) - MAX_LIST_FILES
        return "\n".join(shown) + f"\n[truncated: {rem} more files]"

    def search_code(self, query: str, path_prefix: str = "") -> str:
        """Izin listesindeki dosyalarda deterministik duz alt-dize aramasi yapar."""
        norm_prefix = _validate_prefix(path_prefix)
        if norm_prefix is None:
            return FORBIDDEN_PATH_ERROR
        if not isinstance(query, str) or not query:
            return "ERROR: empty search query"

        matches: list[str] = []
        truncated_count = False
        trunc_tag = " [truncated]"
        max_snippet = MAX_SEARCH_LINE_CHARS - len(trunc_tag)
        for path in self._sorted_paths:
            if norm_prefix and not path.startswith(norm_prefix):
                continue
            for line_no, line_text in enumerate(self._lines[path], start=1):
                if query not in line_text:
                    continue
                if len(matches) >= MAX_SEARCH_MATCHES:
                    truncated_count = True
                    break
                if len(line_text) > MAX_SEARCH_LINE_CHARS:
                    snippet = line_text[:max_snippet] + trunc_tag
                else:
                    snippet = line_text
                matches.append(f"{path}:{line_no}: {snippet}")
            if truncated_count:
                break

        if not matches:
            return "(no matches)"
        out = "\n".join(matches)
        if truncated_count:
            out += f"\n[truncated: more than {MAX_SEARCH_MATCHES} matches]"
        return out

    def read_file(self, path: str, start_line: int = 1, end_line: int | None = None) -> str:
        """Izin listesindeki dosyadan 1-tabanli satir araligini kirpmali olarak okur."""
        norm = _validate_rel_posix(path, allow_dot_slash_prefix=True)
        if norm is None or norm not in self._files:
            return FORBIDDEN_PATH_ERROR

        if isinstance(start_line, bool) or not isinstance(start_line, int) or start_line < 1:
            return "ERROR: invalid line range (start_line must be integer >= 1)"
        if end_line is None:
            req_end = start_line + MAX_READ_LINES - 1
        elif isinstance(end_line, bool) or not isinstance(end_line, int) or end_line < start_line:
            return "ERROR: invalid line range (end_line must be integer >= start_line)"
        else:
            req_end = end_line

        lines = self._lines[norm]
        n_lines = len(lines)
        if n_lines == 0:
            return f"--- FILE: {norm} (empty file) ---"
        if start_line > n_lines:
            return f"ERROR: start_line {start_line} exceeds file length ({n_lines} lines)"

        line_cap_end = start_line + MAX_READ_LINES - 1
        actual_end = min(req_end, n_lines, line_cap_end)
        line_limited = req_end > line_cap_end

        formatted = [f"{ln}: {lines[ln - 1]}" for ln in range(start_line, actual_end + 1)]
        joined = "\n".join(formatted)
        if not line_limited and len(joined) <= MAX_READ_CHARS:
            return joined

        # Satir veya karakter limiti asildi: toplam cikti <= MAX_READ_CHARS kalacak sekilde kirp.
        # Footer'in tam uzunlugu last_ln basamak sayisina bagli; once ust sinirla rezervasyon yap.
        max_footer = f"\n[truncated: requested lines {start_line}-{req_end}, showing {start_line}-{actual_end}]"
        budget = MAX_READ_CHARS - len(max_footer)
        kept: list[str] = []
        used = 0
        last_ln = start_line - 1
        for idx, fline in enumerate(formatted):
            ln = start_line + idx
            sep = 1 if kept else 0
            if used + sep + len(fline) <= budget:
                kept.append(fline)
                used += sep + len(fline)
                last_ln = ln
            else:
                break

        if not kept and budget > 4:
            kept.append(formatted[0][: budget - 3] + "...")
            last_ln = start_line

        footer = f"\n[truncated: requested lines {start_line}-{req_end}, showing {start_line}-{last_ln}]"
        return "\n".join(kept) + footer


# ---- Istem ve mesaj sayimi ---------------------------------------------------

def load_usable_ids(path: Path | str) -> list[str]:
    """`data/scan/usable32.txt` gibi ornek kimlik listesini sirali ve tekrarsiz okur."""
    p = Path(path)
    if p.is_symlink():
        raise A1Error(f"Ornek listesi sembolik bag olamaz: {p}")
    if not p.is_file():
        raise A1Error(f"Ornek listesi bulunamadi: {p}")
    ids: list[str] = []
    seen: set[str] = set()
    for raw in p.read_text(encoding="utf-8").splitlines():
        vid = raw.strip()
        if not vid:
            continue
        _validate_vuln_id(vid)
        if vid in seen:
            raise A1Error(f"Ornek listesinde yinelenen vuln_id: {vid}")
        seen.add(vid)
        ids.append(vid)
    if not ids:
        raise A1Error(f"Ornek listesi bos: {p}")
    return ids


def load_advisory_info(vuln_id: str, advisories_dir: Path | str) -> tuple[list[str], str]:
    """`scripts/build_evidence_prompts.py::advisory_info` ile ozdes ozet ve CWE okuma."""
    vid = _validate_vuln_id(vuln_id)
    adir = Path(advisories_dir)
    p = adir / f"{vid}.json"
    if p.is_symlink():
        raise A1Error(f"Advisory dosyasi sembolik bag olamaz: {p}")
    if not p.exists():
        return [], ""
    rec = json.loads(p.read_text(encoding="utf-8"))
    cwes = sorted(set((rec.get("database_specific") or {}).get("cwe_ids") or []))
    summary = (rec.get("summary") or "").strip()
    if not summary:
        summary = " ".join((rec.get("details") or "").split())[:800]
    return cwes, summary


def build_initial_user_message(vuln_id: str, cwes: Sequence[str], summary: str) -> str:
    cwe_str = ", ".join(cwes) if cwes else "unknown"
    desc = summary or "(not available)"
    return (
        f"Vulnerability: {vuln_id}\n"
        f"Weakness type: {cwe_str}\n"
        f"Description: {desc}\n\n"
        "Explore the repository using the read-only tools (list_files, search_code, read_file) "
        "to locate and inspect the vulnerable code, then respond with ONLY SEARCH/REPLACE edit blocks."
    )


def build_a1_prompt_record(
    vuln_id: str,
    cwes: Sequence[str],
    summary: str,
    *,
    max_new_tokens: int = MAX_NEW_TOKENS,
    temperature: float = TEMPERATURE,
    seed: int = SEED,
) -> dict[str, Any]:
    """`aegis/pipeline.py` ve `OfflineReplayGenerator` ile uyumlu A1 baslangic istem kaydi."""
    return {
        "vuln_id": vuln_id,
        "prompt_version": PROMPT_VERSION,
        "context_strategy": CONTEXT_STRATEGY,
        "context": [],
        "max_new_tokens": max_new_tokens,
        "temperature": temperature,
        "n": N_SAMPLES,
        "seed": seed,
        "messages": [
            {"role": "system", "content": A1_SYSTEM_PROMPT},
            {"role": "user", "content": build_initial_user_message(vuln_id, cwes, summary)},
        ],
    }


def render_qwen_chat(messages: Sequence[Mapping[str, str]]) -> str:
    """Qwen2.5 ChatML biciminde mesaj listesini tek dizgeye cevirir (yerel sayim icin)."""
    parts = [f"<|im_start|>{m['role']}\n{m['content']}<|im_end|>\n" for m in messages]
    parts.append("<|im_start|>assistant\n")
    return "".join(parts)


def wrap_text_counter(
    count_text: Callable[[str], int],
    *,
    template_overhead: int = TEMPLATE_OVERHEAD,
) -> MessageCountFn:
    """Metin tabanli token sayacini (`tok.encode`) mesaj listesi sayacina sarar."""
    def _count(messages: Sequence[Mapping[str, str]]) -> int:
        return int(count_text(render_qwen_chat(messages))) + int(template_overhead)

    return _count


# ---- Arac cagrisi ve yama algilama -------------------------------------------

def has_search_replace_block(text: str) -> bool:
    """Yanitta SEARCH/REPLACE yama blogu izi olup olmadigini denetler."""
    if parse_edits(text):
        return True
    lines = text.splitlines()
    has_file = any(_FILE_HDR_RE.match(ln) for ln in lines)
    has_search = any(ln.strip() == "<<<<<<< SEARCH" for ln in lines)
    return has_file and has_search


def _validate_tool_call_object(
    obj: dict[str, Any],
    *,
    bare_json: bool = False,
) -> tuple[ParsedToolCall | None, str | None]:
    """Ayristirilmis JSON arac nesnesini izin listesi ve arguman tipleriyle dogrular."""
    name = obj.get("name")
    if not isinstance(name, str) or name not in ALLOWED_TOOLS:
        return None, f"ERROR: invalid tool name {name!r}; allowed: {ALLOWED_TOOLS}"

    raw_args = obj.get("arguments", {})
    if raw_args is None:
        raw_args = {}
    if not isinstance(raw_args, dict):
        return None, "ERROR: invalid tool call: 'arguments' must be a JSON object"

    if name == "list_files":
        unknown_keys = set(raw_args) - {"prefix"}
        if unknown_keys:
            return None, f"ERROR: unexpected arguments for list_files: {sorted(unknown_keys)}"
        prefix = raw_args.get("prefix", "")
        if not isinstance(prefix, str):
            return None, "ERROR: list_files 'prefix' must be a string"
        return ParsedToolCall(name="list_files", arguments={"prefix": prefix}, bare_json=bare_json), None

    if name == "search_code":
        unknown_keys = set(raw_args) - {"query", "path_prefix"}
        if unknown_keys:
            return None, f"ERROR: unexpected arguments for search_code: {sorted(unknown_keys)}"
        query = raw_args.get("query")
        if not isinstance(query, str) or not query:
            return None, "ERROR: search_code requires non-empty string 'query'"
        path_prefix = raw_args.get("path_prefix", "")
        if not isinstance(path_prefix, str):
            return None, "ERROR: search_code 'path_prefix' must be a string"
        return ParsedToolCall(
            name="search_code",
            arguments={"query": query, "path_prefix": path_prefix},
            bare_json=bare_json,
        ), None

    # read_file
    unknown_keys = set(raw_args) - {"path", "start_line", "end_line"}
    if unknown_keys:
        return None, f"ERROR: unexpected arguments for read_file: {sorted(unknown_keys)}"
    path = raw_args.get("path")
    if not isinstance(path, str) or not path:
        return None, "ERROR: read_file requires non-empty string 'path'"
    start_line = raw_args.get("start_line", 1)
    if isinstance(start_line, bool) or not isinstance(start_line, int):
        return None, "ERROR: read_file 'start_line' must be an integer"
    end_line = raw_args.get("end_line", start_line + MAX_READ_LINES - 1)
    if isinstance(end_line, bool) or not isinstance(end_line, int):
        return None, "ERROR: read_file 'end_line' must be an integer"
    return ParsedToolCall(
        name="read_file",
        arguments={"path": path, "start_line": start_line, "end_line": end_line},
        bare_json=bare_json,
    ), None


def parse_tool_call(
    text: str,
    *,
    allow_bare_json: bool = False,
) -> tuple[ParsedToolCall | None, str | None]:
    """Yanittaki tek `<tool_call>{...}</tool_call>` (veya `-p2` kipinde tek ciplak JSON) cagrisini ayristirir.

    Donus:
      - `(ParsedToolCall, None)` : gecerli tek arac cagrisi.
      - `(None, None)`           : `<tool_call>` etiketi yok (ve tolerans kuralina uymadi).
      - `(None, error_msg)`      : bozuk, coklu veya gecersiz arac cagrisi.
    """
    matches = _TOOL_CALL_RE.findall(text)
    if not matches:
        if "<tool_call>" in text or "</tool_call>" in text:
            return None, "ERROR: invalid tool call: unclosed or malformed <tool_call> tag"
        if allow_bare_json and "```" not in text and not has_search_replace_block(text):
            stripped = text.strip()
            try:
                bare_obj = json.loads(stripped)
            except json.JSONDecodeError:
                return None, None
            if isinstance(bare_obj, dict) and "name" in bare_obj:
                return _validate_tool_call_object(bare_obj, bare_json=True)
        return None, None
    if len(matches) > 1:
        return None, "ERROR: invalid tool call: emit only one <tool_call> per turn"

    raw_json = matches[0].strip()
    try:
        obj = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        return None, f"ERROR: invalid tool call JSON: {exc}"
    if not isinstance(obj, dict):
        return None, "ERROR: invalid tool call: JSON object expected"

    return _validate_tool_call_object(obj, bare_json=False)


# ---- Baglam penceresi yoneticisi & ajan dongusu ------------------------------

@dataclass
class _MiddleTurn:
    step: int
    assistant_content: str
    user_content: str
    compacted: bool = False


class A1AgentSession:
    """Tek bir `vuln_id` icin `max_steps = 8` salt-okunur kesif oturumu."""

    def __init__(
        self,
        *,
        vuln_id: str,
        cwes: Sequence[str],
        summary: str,
        repo: A1SourceRepo,
        count: MessageCountFn,
        max_steps: int = MAX_STEPS,
        context_len: int = CONTEXT_LEN,
        max_new_tokens: int = MAX_NEW_TOKENS,
        allow_bare_json: bool = False,
    ) -> None:
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or max_steps < 1:
            raise A1Error(f"max_steps >= 1 tamsayi olmali: {max_steps!r}")
        if isinstance(context_len, bool) or not isinstance(context_len, int) or context_len < 64:
            raise A1Error(f"context_len gecersiz: {context_len!r}")
        if (
            isinstance(max_new_tokens, bool)
            or not isinstance(max_new_tokens, int)
            or max_new_tokens < 1
            or max_new_tokens >= context_len
        ):
            raise A1Error(f"max_new_tokens gecersiz: {max_new_tokens!r}")
        if not isinstance(allow_bare_json, bool):
            raise A1Error(f"allow_bare_json bool olmali: {allow_bare_json!r}")

        self.vuln_id = _validate_vuln_id(vuln_id)
        self.cwes = list(cwes)
        self.summary = summary
        self.repo = repo
        self.count = count
        self.max_steps = max_steps
        self.context_len = context_len
        self.max_new_tokens = max_new_tokens
        self.allow_bare_json = allow_bare_json
        self.prompt_ceiling = context_len - max_new_tokens

        self._system_msg = {"role": "system", "content": A1_SYSTEM_PROMPT}
        self._initial_user_msg = {
            "role": "user",
            "content": build_initial_user_message(self.vuln_id, self.cwes, self.summary),
        }
        base_tokens = int(self.count([self._system_msg, self._initial_user_msg]))
        if base_tokens > self.prompt_ceiling:
            raise A1Error(
                f"{self.vuln_id}: sabit sistem + baslangic istemi tavanini asiyor "
                f"({base_tokens} > {self.prompt_ceiling})"
            )

        self._turns: list[_MiddleTurn] = []
        self._done = False
        self._final_response = ""
        self._context_compacted = 0
        self._n_list_files = 0
        self._n_search_code = 0
        self._n_read_file = 0
        self._n_bare_json_tool_calls = 0
        self._n_invalid_tool_calls = 0
        self._n_forbidden_path_attempts = 0
        self._step_prompt_tokens: list[int] = []
        self._step_completion_tokens: list[int] = []
        self._finish_reasons: list[str] = []
        self._trajectory: list[dict[str, Any]] = []
        self._inspected_spans: list[list[Any]] = []
        self._last_prepared_prompt_tokens: int | None = None

    @property
    def done(self) -> bool:
        return self._done

    @property
    def current_step(self) -> int:
        return len(self._trajectory) + 1

    def _assemble_messages(self, turns: Sequence[_MiddleTurn], *, force_final: bool) -> list[dict[str, str]]:
        msgs: list[dict[str, str]] = [self._system_msg, self._initial_user_msg]
        for idx, turn in enumerate(turns):
            msgs.append({"role": "assistant", "content": turn.assistant_content})
            u_content = turn.user_content
            if force_final and idx == len(turns) - 1:
                u_content = f"{u_content}\n\n{FORCED_FINAL_INSTRUCTION}"
            msgs.append({"role": "user", "content": u_content})
        if force_final and not turns:
            msgs[1] = {
                "role": "user",
                "content": f"{self._initial_user_msg['content']}\n\n{FORCED_FINAL_INSTRUCTION}",
            }
        return msgs

    def _truncate_text_to_fit(
        self,
        turns: list[_MiddleTurn],
        *,
        force_final: bool,
    ) -> list[dict[str, str]]:
        """Son tur arac ciktisini satir sinirinda kirparak `prompt_ceiling` altina indirir."""
        last = turns[-1]
        lines = last.user_content.splitlines()
        tag = "[truncated]"

        def _candidate(kept_lines: list[str]) -> list[dict[str, str]]:
            body = "\n".join(kept_lines)
            suffix_text = f"{body}\n{tag}" if body else tag
            patched = list(turns[:-1]) + [
                _MiddleTurn(
                    step=last.step,
                    assistant_content=last.assistant_content,
                    user_content=suffix_text,
                    compacted=last.compacted,
                )
            ]
            return self._assemble_messages(patched, force_final=force_final)

        lo, hi = 0, len(lines)
        best_msgs: list[dict[str, str]] | None = None
        best_mid = 0
        while lo <= hi:
            mid = (lo + hi) // 2
            msgs = _candidate(lines[:mid])
            if int(self.count(msgs)) <= self.prompt_ceiling:
                best_msgs = msgs
                best_mid = mid
                lo = mid + 1
            else:
                hi = mid - 1

        if best_msgs is not None:
            last.user_content = (
                "\n".join(lines[:best_mid]) + f"\n{tag}" if best_mid > 0 else tag
            )
            return best_msgs

        # Ilk satir tek basina cok uzunsa karakter duzeyinde kirp (yine [truncated] ile).
        if lines:
            first = lines[0]
            c_lo, c_hi = 0, len(first)
            best_c = 0
            while c_lo <= c_hi:
                c_mid = (c_lo + c_hi) // 2
                piece = first[:c_mid] + (" " + tag if c_mid > 0 else tag)
                patched = list(turns[:-1]) + [
                    _MiddleTurn(
                        step=last.step,
                        assistant_content=last.assistant_content,
                        user_content=piece,
                        compacted=last.compacted,
                    )
                ]
                msgs = self._assemble_messages(patched, force_final=force_final)
                if int(self.count(msgs)) <= self.prompt_ceiling:
                    best_c = c_mid
                    c_lo = c_mid + 1
                else:
                    c_hi = c_mid - 1
            last.user_content = first[:best_c] + (" " + tag if best_c > 0 else tag)
            msgs = self._assemble_messages(turns, force_final=force_final)
            if int(self.count(msgs)) <= self.prompt_ceiling:
                return msgs

        last.user_content = tag
        return self._assemble_messages(turns, force_final=force_final)

    def prepare_messages(self) -> tuple[list[dict[str, str]], int]:
        """Bir sonraki adim icin tavan (`<= 6656`) icinde kalacak mesaj listesini hazirlar."""
        if self._done:
            raise A1Error(f"{self.vuln_id}: tamamlanmis oturumda prepare_messages cagrilamaz")
        force_final = self.current_step == self.max_steps
        msgs = self._assemble_messages(self._turns, force_final=force_final)
        n_tokens = int(self.count(msgs))
        if n_tokens <= self.prompt_ceiling:
            self._last_prepared_prompt_tokens = n_tokens
            return msgs, n_tokens

        # 1) En eski ara kesif turlarini (son tur haric) deterministik olarak sikistir.
        for turn in self._turns[:-1]:
            if turn.compacted:
                continue
            turn.user_content = f"[history compacted: step {turn.step} tool output omitted]"
            turn.compacted = True
            self._context_compacted += 1
            msgs = self._assemble_messages(self._turns, force_final=force_final)
            n_tokens = int(self.count(msgs))
            if n_tokens <= self.prompt_ceiling:
                self._last_prepared_prompt_tokens = n_tokens
                return msgs, n_tokens

        # 2) Hala tavan ustundeyse son turun arac ciktisini satir sinirinda kirp.
        if self._turns:
            msgs = self._truncate_text_to_fit(self._turns, force_final=force_final)
            n_tokens = int(self.count(msgs))
            if n_tokens <= self.prompt_ceiling:
                self._last_prepared_prompt_tokens = n_tokens
                return msgs, n_tokens

        # 3) Cok dar tavanda tum ara turlar zaten sikistirildiysa en eski ara turlari dusur
        #    (sistem, baslangic sorgusu ve en son tur daima korunur).
        while len(self._turns) > 1 and n_tokens > self.prompt_ceiling:
            self._turns.pop(0)
            msgs = self._assemble_messages(self._turns, force_final=force_final)
            n_tokens = int(self.count(msgs))

        if n_tokens > self.prompt_ceiling:
            raise A1Error(
                f"{self.vuln_id}: adim {self.current_step} istemi tavana sigdirilamadi "
                f"({n_tokens} > {self.prompt_ceiling})"
            )
        self._last_prepared_prompt_tokens = n_tokens
        return msgs, n_tokens

    def _record_span(self, path: str, start_line: int, end_line: int) -> None:
        norm = _validate_rel_posix(path, allow_dot_slash_prefix=True)
        if norm is None or norm not in self.repo.files:
            return
        span = [norm, int(start_line), int(end_line)]
        if span not in self._inspected_spans:
            self._inspected_spans.append(span)

    def advance(self, completion: StepCompletion) -> bool:
        """Model yanitini isler, gerekirse salt-okunur araci calistirir ve tamamlanma durumunu doner."""
        if self._done:
            raise A1Error(f"{self.vuln_id}: tamamlanmis oturumda advance cagrilamaz")

        step_num = self.current_step
        finish_reason = completion.finish_reason
        if finish_reason not in VALID_FINISH_REASONS:
            raise A1Error(
                f"{self.vuln_id} adim {step_num}: gecersiz finish_reason={finish_reason!r}"
            )
        if isinstance(completion.completion_tokens, bool) or not isinstance(completion.completion_tokens, int):
            raise A1Error(f"{self.vuln_id} adim {step_num}: completion_tokens int olmali")
        if not (0 <= completion.completion_tokens <= self.max_new_tokens):
            raise A1Error(
                f"{self.vuln_id} adim {step_num}: completion_tokens={completion.completion_tokens} "
                f"(0..{self.max_new_tokens})"
            )
        if finish_reason == "length" and completion.completion_tokens != self.max_new_tokens:
            raise A1Error(
                f"{self.vuln_id} adim {step_num}: finish_reason='length' ama "
                f"completion_tokens={completion.completion_tokens} != {self.max_new_tokens}"
            )

        pt = completion.prompt_tokens
        if pt is None:
            if self._last_prepared_prompt_tokens is None:
                _, pt = self.prepare_messages()
            else:
                pt = self._last_prepared_prompt_tokens
        if isinstance(pt, bool) or not isinstance(pt, int) or pt < 1 or pt > self.prompt_ceiling:
            raise A1Error(
                f"{self.vuln_id} adim {step_num}: prompt_tokens={pt!r} gecersiz (1..{self.prompt_ceiling})"
            )

        self._step_prompt_tokens.append(pt)
        self._step_completion_tokens.append(completion.completion_tokens)
        self._finish_reasons.append(finish_reason)
        self._last_prepared_prompt_tokens = None

        text = completion.text
        if not isinstance(text, str):
            raise A1Error(f"{self.vuln_id} adim {step_num}: completion.text str olmali")

        # Son adim (t = max_steps): arac cagrisi kesinlikle kapali; dogrudan final yanit.
        if step_num == self.max_steps:
            self._trajectory.append({
                "step": step_num,
                "prompt_tokens": pt,
                "completion_tokens": completion.completion_tokens,
                "finish_reason": finish_reason,
                "response": text,
                "action": "forced_final",
                "tool_name": None,
                "tool_args": None,
                "tool_output": None,
                "forbidden_path": False,
            })
            self._final_response = text
            self._done = True
            return True

        parsed_call, parse_err = parse_tool_call(text, allow_bare_json=self.allow_bare_json)
        if parse_err is not None:
            self._n_invalid_tool_calls += 1
            self._turns.append(_MiddleTurn(step=step_num, assistant_content=text, user_content=parse_err))
            self._trajectory.append({
                "step": step_num,
                "prompt_tokens": pt,
                "completion_tokens": completion.completion_tokens,
                "finish_reason": finish_reason,
                "response": text,
                "action": "invalid_tool_call",
                "tool_name": None,
                "tool_args": None,
                "tool_output": parse_err,
                "forbidden_path": False,
            })
            return False

        if parsed_call is None:
            if has_search_replace_block(text):
                self._trajectory.append({
                    "step": step_num,
                    "prompt_tokens": pt,
                    "completion_tokens": completion.completion_tokens,
                    "finish_reason": finish_reason,
                    "response": text,
                    "action": "final_patch",
                    "tool_name": None,
                    "tool_args": None,
                    "tool_output": None,
                    "forbidden_path": False,
                })
                self._final_response = text
                self._done = True
                return True

            self._n_invalid_tool_calls += 1
            err_msg = (
                "ERROR: invalid response: emit either a single <tool_call>...</tool_call> "
                "or SEARCH/REPLACE edit blocks."
            )
            self._turns.append(_MiddleTurn(step=step_num, assistant_content=text, user_content=err_msg))
            self._trajectory.append({
                "step": step_num,
                "prompt_tokens": pt,
                "completion_tokens": completion.completion_tokens,
                "finish_reason": finish_reason,
                "response": text,
                "action": "invalid_tool_call",
                "tool_name": None,
                "tool_args": None,
                "tool_output": err_msg,
                "forbidden_path": False,
            })
            return False

        # Gecerli arac cagrisini calistir.
        if parsed_call.bare_json:
            self._n_bare_json_tool_calls += 1
        tool_name = parsed_call.name
        tool_args = parsed_call.arguments
        if tool_name == "list_files":
            self._n_list_files += 1
            tool_out = self.repo.list_files(tool_args["prefix"])
        elif tool_name == "search_code":
            self._n_search_code += 1
            tool_out = self.repo.search_code(tool_args["query"], tool_args["path_prefix"])
        else:
            self._n_read_file += 1
            tool_out = self.repo.read_file(
                tool_args["path"], tool_args["start_line"], tool_args["end_line"]
            )
            if not tool_out.startswith("ERROR:"):
                self._record_span(tool_args["path"], tool_args["start_line"], tool_args["end_line"])

        forbidden = tool_out == FORBIDDEN_PATH_ERROR
        if forbidden:
            self._n_forbidden_path_attempts += 1

        tool_msg = f"Tool result ({tool_name}):\n{tool_out}"
        self._turns.append(_MiddleTurn(step=step_num, assistant_content=text, user_content=tool_msg))
        self._trajectory.append({
            "step": step_num,
            "prompt_tokens": pt,
            "completion_tokens": completion.completion_tokens,
            "finish_reason": finish_reason,
            "response": text,
            "action": "tool_call",
            "tool_name": tool_name,
            "tool_args": dict(tool_args),
            "tool_output": tool_out,
            "forbidden_path": forbidden,
        })
        return False

    def build_record(
        self,
        *,
        model: str = MODEL_NAME,
        model_revision: str,
        vllm_version: str,
        torch_version: str,
        provider: str = DEFAULT_PROVIDER,
        latency_s: float = 0.0,
    ) -> dict[str, Any]:
        """`OfflineReplayGenerator` ve Week 10 dogrulamasiyla uyumlu JSONL kaydi uretir."""
        if not self._done:
            raise A1Error(f"{self.vuln_id}: tamamlanmamis oturumdan kayit olusturulamaz")
        n_tools = self._n_list_files + self._n_search_code + self._n_read_file
        rec: dict[str, Any] = {
            "vuln_id": self.vuln_id,
            "sample_idx": 0,
            "model": model,
            "model_revision": model_revision,
            "provider": provider,
            "prompt_version": PROMPT_VERSION,
            "context_strategy": CONTEXT_STRATEGY,
            "context": list(self._inspected_spans),
            "temperature": TEMPERATURE,
            "top_p": TOP_P,
            "max_tokens": self.max_new_tokens,
            "seed": SEED,
            "vllm_version": vllm_version,
            "torch_version": torch_version,
            "prompt_tokens": sum(self._step_prompt_tokens),
            "completion_tokens": sum(self._step_completion_tokens),
            "finish_reason": self._finish_reasons[-1],
            "latency_s": float(latency_s),
            "response": self._final_response,
            "n_agent_steps": len(self._trajectory),
            "n_tool_calls": n_tools,
            "n_list_files": self._n_list_files,
            "n_search_code": self._n_search_code,
            "n_read_file": self._n_read_file,
            "n_invalid_tool_calls": self._n_invalid_tool_calls,
            "n_forbidden_path_attempts": self._n_forbidden_path_attempts,
            "context_compacted": self._context_compacted,
            "step_prompt_tokens": list(self._step_prompt_tokens),
            "step_completion_tokens": list(self._step_completion_tokens),
            "finish_reasons": list(self._finish_reasons),
            "trajectory": list(self._trajectory),
        }
        if self.allow_bare_json:
            rec["tool_call_parser"] = TOOL_CALL_PARSER_P2
            rec["n_bare_json_tool_calls"] = self._n_bare_json_tool_calls
        return rec


def run_agent_a1(
    *,
    vuln_id: str,
    cwes: Sequence[str],
    summary: str,
    repo: A1SourceRepo,
    generate_fn: StepGenerateFn,
    count: MessageCountFn,
    model: str = MODEL_NAME,
    model_revision: str = "unknown",
    vllm_version: str = EXPECTED_VLLM_VERSION,
    torch_version: str = "unknown",
    provider: str = DEFAULT_PROVIDER,
    max_steps: int = MAX_STEPS,
    context_len: int = CONTEXT_LEN,
    max_new_tokens: int = MAX_NEW_TOKENS,
    measure_latency: bool = True,
    allow_bare_json: bool = False,
) -> dict[str, Any]:
    """Tek bir `vuln_id` icin A1 kesif dongusunu bastan sona calistirir."""
    session = A1AgentSession(
        vuln_id=vuln_id,
        cwes=cwes,
        summary=summary,
        repo=repo,
        count=count,
        max_steps=max_steps,
        context_len=context_len,
        max_new_tokens=max_new_tokens,
        allow_bare_json=allow_bare_json,
    )
    t0 = time.monotonic() if measure_latency else 0.0
    while not session.done:
        msgs, _ = session.prepare_messages()
        comp = generate_fn(msgs, max_new_tokens)
        session.advance(comp)
    latency = (time.monotonic() - t0) if measure_latency else 0.0
    return session.build_record(
        model=model,
        model_revision=model_revision,
        vllm_version=vllm_version,
        torch_version=torch_version,
        provider=provider,
        latency_s=latency,
    )


# ---- Week 10 cikti dogrulayicisi (`check_week10_outputs`) ---------------------

def _is_exact_int(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, int)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"gecersiz JSON sabiti: {token}")


def _read_jsonl_strict(path: Path, label: str) -> tuple[list[tuple[int, dict[str, Any]]], str]:
    if path.is_symlink():
        raise A1ValidationError(f"{path}:1: {label} sembolik bag olamaz")
    if not path.is_file():
        raise A1ValidationError(f"{path}:1: {label} dosyasi bulunamadi")
    raw_bytes = path.read_bytes()
    sha = _sha256_bytes(raw_bytes)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise A1ValidationError(f"{path}:1: {label} UTF-8 cozulemedi: {exc}") from exc
    rows: list[tuple[int, dict[str, Any]]] = []
    for lineno, raw in enumerate(io.StringIO(text), start=1):
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError) as exc:
            raise A1ValidationError(f"{path}:{lineno}: bozuk JSON satiri: {exc}") from None
        if not isinstance(obj, dict):
            raise A1ValidationError(f"{path}:{lineno}: JSON nesnesi (dict) bekleniyor")
        rows.append((lineno, obj))
    return rows, sha


def _same_json_value(a: Any, b: Any) -> bool:
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same_json_value(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a) == set(b) and all(_same_json_value(a[k], b[k]) for k in a)
    return a == b


def _validate_common_record(
    rec: Mapping[str, Any],
    ctx: str,
    vid: str,
    *,
    expected_provider: str,
) -> tuple[str, str, str]:
    if rec.get("model") != MODEL_NAME:
        raise A1ValidationError(f"{ctx} ({vid}): model={rec.get('model')!r} != {MODEL_NAME!r}")
    if rec.get("provider") != expected_provider:
        raise A1ValidationError(
            f"{ctx} ({vid}): provider={rec.get('provider')!r} != {expected_provider!r}"
        )

    temp = rec.get("temperature")
    if not is_finite_real(temp) or not math.isclose(float(temp), TEMPERATURE, rel_tol=1e-9, abs_tol=1e-9):
        raise A1ValidationError(f"{ctx} ({vid}): temperature={temp!r} != {TEMPERATURE!r}")
    top_p = rec.get("top_p")
    if not is_finite_real(top_p) or not math.isclose(float(top_p), TOP_P, rel_tol=1e-9, abs_tol=1e-9):
        raise A1ValidationError(f"{ctx} ({vid}): top_p={top_p!r} != {TOP_P!r}")
    seed = rec.get("seed")
    if not _is_exact_int(seed) or seed != SEED:
        raise A1ValidationError(f"{ctx} ({vid}): seed={seed!r} != {SEED!r}")
    max_tokens = rec.get("max_tokens")
    if not _is_exact_int(max_tokens) or max_tokens != MAX_NEW_TOKENS:
        raise A1ValidationError(f"{ctx} ({vid}): max_tokens={max_tokens!r} != {MAX_NEW_TOKENS!r}")

    fr = rec.get("finish_reason")
    if not isinstance(fr, str) or fr not in VALID_FINISH_REASONS:
        raise A1ValidationError(
            f"{ctx} ({vid}): finish_reason={fr!r} gecersiz ({sorted(VALID_FINISH_REASONS)})"
        )
    if not isinstance(rec.get("response"), str):
        raise A1ValidationError(f"{ctx} ({vid}): response str olmali")
    if not isinstance(rec.get("context"), list):
        raise A1ValidationError(f"{ctx} ({vid}): context liste olmali")

    for str_field in ("prompt_version", "context_strategy", "model_revision", "vllm_version", "torch_version"):
        val = rec.get(str_field)
        if not isinstance(val, str) or not val.strip():
            raise A1ValidationError(f"{ctx} ({vid}): {str_field} bos veya gecersiz: {val!r}")

    if rec["vllm_version"] != EXPECTED_VLLM_VERSION:
        raise A1ValidationError(
            f"{ctx} ({vid}): vllm_version={rec['vllm_version']!r} != {EXPECTED_VLLM_VERSION!r}"
        )

    pt = rec.get("prompt_tokens")
    ct = rec.get("completion_tokens")
    if not _is_exact_int(pt) or pt < 1:
        raise A1ValidationError(f"{ctx} ({vid}): prompt_tokens={pt!r} >= 1 tamsayi olmali")
    if not _is_exact_int(ct) or ct < 0:
        raise A1ValidationError(f"{ctx} ({vid}): completion_tokens={ct!r} >= 0 tamsayi olmali")

    return rec["model_revision"], rec["vllm_version"], rec["torch_version"]


def _validate_naive_arm(
    arm: str,
    output_path: Path,
    prompt_path: Path,
    usable_set: set[str],
    *,
    expected_provider: str,
) -> dict[str, Any]:
    want_arm, want_sel, want_budget, _ = NAIVE_ARMS[arm]
    prompt_rows_raw, prompts_sha = _read_jsonl_strict(prompt_path, f"{arm} istem")
    prompt_by_vid: dict[str, dict[str, Any]] = {}
    for lineno, prow in prompt_rows_raw:
        pctx = f"{prompt_path}:{lineno}"
        vid = prow.get("vuln_id")
        if not isinstance(vid, str) or not vid:
            raise A1ValidationError(f"{pctx}: gecersiz vuln_id: {vid!r}")
        if vid in prompt_by_vid:
            raise A1ValidationError(f"{pctx} ({vid}): istemde yinelenen vuln_id")
        if prow.get("evidence_arm") != want_arm or prow.get("evidence_selector") != want_sel:
            raise A1ValidationError(
                f"{pctx} ({vid}): istem arm/selector={prow.get('evidence_arm')!r}/{prow.get('evidence_selector')!r}"
            )
        if prow.get("evidence_budget") != want_budget:
            raise A1ValidationError(f"{pctx} ({vid}): istem evidence_budget={prow.get('evidence_budget')!r}")
        prompt_by_vid[vid] = prow

    if set(prompt_by_vid) != usable_set:
        missing = sorted(usable_set - set(prompt_by_vid))
        extra = sorted(set(prompt_by_vid) - usable_set)
        raise A1ValidationError(
            f"{prompt_path}:1: usable32 kapsami uyusmuyor (eksik={missing}, fazla={extra})"
        )

    out_rows, outputs_sha = _read_jsonl_strict(output_path, f"{arm} cikti")
    seen_vids: set[str] = set()
    arm_env: tuple[str, str, str] | None = None
    n_length = 0
    n_empty = 0
    total_prompt = 0
    total_completion = 0

    for lineno, rec in out_rows:
        ctx = f"{output_path}:{lineno}"
        vid = rec.get("vuln_id")
        if not isinstance(vid, str) or not vid:
            raise A1ValidationError(f"{ctx}: gecersiz veya eksik vuln_id: {vid!r}")
        sample_idx = rec.get("sample_idx")
        if not _is_exact_int(sample_idx) or sample_idx != 0:
            raise A1ValidationError(f"{ctx} ({vid}): sample_idx={sample_idx!r} != 0")
        if vid in seen_vids:
            raise A1ValidationError(f"{ctx} ({vid}): yinelenen vuln_id kaydi")
        if vid not in usable_set:
            raise A1ValidationError(f"{ctx} ({vid}): usable32 disi vuln_id")
        seen_vids.add(vid)

        row_env = _validate_common_record(rec, ctx, vid, expected_provider=expected_provider)
        if arm_env is None:
            arm_env = row_env
        elif row_env != arm_env:
            raise A1ValidationError(f"{ctx} ({vid}): kol ici ortam farkli ({row_env} != {arm_env})")

        if rec["prompt_tokens"] > PROMPT_CEILING:
            raise A1ValidationError(
                f"{ctx} ({vid}): prompt_tokens={rec['prompt_tokens']} > {PROMPT_CEILING}"
            )
        if rec["completion_tokens"] > MAX_NEW_TOKENS:
            raise A1ValidationError(
                f"{ctx} ({vid}): completion_tokens={rec['completion_tokens']} > {MAX_NEW_TOKENS}"
            )
        if rec["finish_reason"] == "length" and rec["completion_tokens"] != MAX_NEW_TOKENS:
            raise A1ValidationError(
                f"{ctx} ({vid}): finish_reason='length' ama completion_tokens={rec['completion_tokens']}"
            )

        prow = prompt_by_vid[vid]
        for field in (
            "prompt_version",
            "context_strategy",
            "context",
            "evidence_arm",
            "evidence_selector",
            "evidence_budget",
        ):
            if not _same_json_value(rec.get(field), prow.get(field)):
                raise A1ValidationError(
                    f"{ctx} ({vid}): {field}={rec.get(field)!r} != istem {prow.get(field)!r}"
                )
        if "prompt_sha256" in rec:
            want_psha = canonical_messages_sha256(prow["messages"])
            if rec["prompt_sha256"] != want_psha:
                raise A1ValidationError(
                    f"{ctx} ({vid}): prompt_sha256={rec['prompt_sha256']!r} != {want_psha!r}"
                )

        if rec["finish_reason"] == "length":
            n_length += 1
        if not rec["response"].strip():
            n_empty += 1
        total_prompt += rec["prompt_tokens"]
        total_completion += rec["completion_tokens"]

    missing = sorted(usable_set - seen_vids)
    if missing:
        raise A1ValidationError(f"{output_path}:1: eksik usable32 kayitlari: {missing}")

    assert arm_env is not None
    return {
        "status": "ok",
        "arm": arm,
        "experiment": arm,
        "n": len(usable_set),
        "n_calls": len(usable_set),
        "prompt_tokens": total_prompt,
        "completion_tokens": total_completion,
        "total_tokens": total_prompt + total_completion,
        "finish_length": n_length,
        "empty_response": n_empty,
        "model_revision": arm_env[0],
        "vllm_version": arm_env[1],
        "torch_version": arm_env[2],
        "prompts_sha256": prompts_sha,
        "outputs_sha256": outputs_sha,
    }


def _validate_a1_trajectory(
    rec: Mapping[str, Any],
    ctx: str,
    vid: str,
    *,
    allow_bare_json: bool = False,
) -> None:
    missing = [k for k in A1_METRIC_KEYS if k not in rec]
    if missing:
        raise A1ValidationError(f"{ctx} ({vid}): A1 alanlari eksik: {missing}")

    if allow_bare_json:
        parser_ver = rec.get("tool_call_parser")
        if parser_ver != TOOL_CALL_PARSER_P2:
            raise A1ValidationError(
                f"{ctx} ({vid}): tool_call_parser={parser_ver!r} != {TOOL_CALL_PARSER_P2!r}"
            )
        if "n_bare_json_tool_calls" not in rec:
            raise A1ValidationError(
                f"{ctx} ({vid}): A1 -p2 alanlari eksik: ['n_bare_json_tool_calls']"
            )
    else:
        for forbidden_p2_key in ("tool_call_parser", "n_bare_json_tool_calls"):
            if forbidden_p2_key in rec:
                raise A1ValidationError(
                    f"{ctx} ({vid}): ana A1 kaydinda -p2 alani bulunamaz: {forbidden_p2_key!r}"
                )

    if rec["prompt_version"] != PROMPT_VERSION:
        raise A1ValidationError(
            f"{ctx} ({vid}): prompt_version={rec['prompt_version']!r} != {PROMPT_VERSION!r}"
        )
    if rec["context_strategy"] != CONTEXT_STRATEGY:
        raise A1ValidationError(
            f"{ctx} ({vid}): context_strategy={rec['context_strategy']!r} != {CONTEXT_STRATEGY!r}"
        )

    n_steps = rec["n_agent_steps"]
    if not _is_exact_int(n_steps) or not (1 <= n_steps <= MAX_STEPS):
        raise A1ValidationError(f"{ctx} ({vid}): n_agent_steps={n_steps!r} (1..{MAX_STEPS})")

    for int_field in (
        "n_tool_calls",
        "n_list_files",
        "n_search_code",
        "n_read_file",
        "n_invalid_tool_calls",
        "n_forbidden_path_attempts",
        "context_compacted",
    ):
        val = rec[int_field]
        if not _is_exact_int(val) or val < 0:
            raise A1ValidationError(f"{ctx} ({vid}): {int_field}={val!r} >= 0 tamsayi olmali")

    tool_sum = rec["n_list_files"] + rec["n_search_code"] + rec["n_read_file"]
    if rec["n_tool_calls"] != tool_sum or rec["n_tool_calls"] > MAX_TOOL_CALLS:
        raise A1ValidationError(
            f"{ctx} ({vid}): n_tool_calls={rec['n_tool_calls']} tutarsiz veya > {MAX_TOOL_CALLS} (sum={tool_sum})"
        )
    if allow_bare_json:
        n_bare = rec["n_bare_json_tool_calls"]
        if not _is_exact_int(n_bare) or not (0 <= n_bare <= rec["n_tool_calls"]):
            raise A1ValidationError(
                f"{ctx} ({vid}): n_bare_json_tool_calls={n_bare!r} (0..{rec['n_tool_calls']})"
            )

    step_pts = rec["step_prompt_tokens"]
    step_cts = rec["step_completion_tokens"]
    step_frs = rec["finish_reasons"]
    traj = rec["trajectory"]
    if (
        not isinstance(step_pts, list)
        or not isinstance(step_cts, list)
        or not isinstance(step_frs, list)
        or not isinstance(traj, list)
        or not (len(step_pts) == len(step_cts) == len(step_frs) == len(traj) == n_steps)
    ):
        raise A1ValidationError(f"{ctx} ({vid}): adim listeleri uzunlugu n_agent_steps={n_steps} ile uyusmuyor")

    for i in range(n_steps):
        pt = step_pts[i]
        ct = step_cts[i]
        fr = step_frs[i]
        if not _is_exact_int(pt) or not (1 <= pt <= PROMPT_CEILING):
            raise A1ValidationError(
                f"{ctx} ({vid}): step_prompt_tokens[{i}]={pt!r} (1..{PROMPT_CEILING})"
            )
        if not _is_exact_int(ct) or not (0 <= ct <= MAX_NEW_TOKENS):
            raise A1ValidationError(
                f"{ctx} ({vid}): step_completion_tokens[{i}]={ct!r} (0..{MAX_NEW_TOKENS})"
            )
        if not isinstance(fr, str) or fr not in VALID_FINISH_REASONS:
            raise A1ValidationError(f"{ctx} ({vid}): finish_reasons[{i}]={fr!r} gecersiz")
        if fr == "length" and ct != MAX_NEW_TOKENS:
            raise A1ValidationError(
                f"{ctx} ({vid}): adim {i + 1} finish_reason='length' ama completion_tokens={ct}"
            )

    if rec["prompt_tokens"] != sum(step_pts):
        raise A1ValidationError(
            f"{ctx} ({vid}): prompt_tokens={rec['prompt_tokens']} != sum(step_prompt_tokens)={sum(step_pts)}"
        )
    if rec["completion_tokens"] != sum(step_cts):
        raise A1ValidationError(
            f"{ctx} ({vid}): completion_tokens={rec['completion_tokens']} != sum(step_completion_tokens)={sum(step_cts)}"
        )
    if rec["finish_reason"] != step_frs[-1]:
        raise A1ValidationError(
            f"{ctx} ({vid}): finish_reason={rec['finish_reason']!r} != finish_reasons[-1]={step_frs[-1]!r}"
        )

    valid_actions = {"tool_call", "final_patch", "invalid_tool_call", "forced_final"}
    c_tool = c_list = c_search = c_read = c_invalid = c_forbid = 0
    for i, item in enumerate(traj):
        if not isinstance(item, dict):
            raise A1ValidationError(f"{ctx} ({vid}): trajectory[{i}] dict olmali")
        if item.get("step") != i + 1:
            raise A1ValidationError(f"{ctx} ({vid}): trajectory[{i}].step={item.get('step')!r} != {i + 1}")
        if item.get("prompt_tokens") != step_pts[i] or item.get("completion_tokens") != step_cts[i]:
            raise A1ValidationError(f"{ctx} ({vid}): trajectory[{i}] token sayilari uyumsuz")
        if item.get("finish_reason") != step_frs[i]:
            raise A1ValidationError(f"{ctx} ({vid}): trajectory[{i}] finish_reason uyumsuz")
        if not isinstance(item.get("response"), str):
            raise A1ValidationError(f"{ctx} ({vid}): trajectory[{i}].response str olmali")
        action = item.get("action")
        if action not in valid_actions:
            raise A1ValidationError(f"{ctx} ({vid}): trajectory[{i}].action={action!r} gecersiz")
        is_last = i == n_steps - 1
        if not is_last and action in ("final_patch", "forced_final"):
            raise A1ValidationError(
                f"{ctx} ({vid}): ara adim {i + 1} final eylem tasiyor: {action!r}"
            )
        if i + 1 == MAX_STEPS and (action != "forced_final" or item.get("tool_name") is not None):
            raise A1ValidationError(
                f"{ctx} ({vid}): t={MAX_STEPS} zorunlu final adiminda arac kapali olmali"
            )
        if action == "tool_call":
            c_tool += 1
            tname = item.get("tool_name")
            if tname == "list_files":
                c_list += 1
            elif tname == "search_code":
                c_search += 1
            elif tname == "read_file":
                c_read += 1
            else:
                raise A1ValidationError(f"{ctx} ({vid}): trajectory[{i}] gecersiz tool_name={tname!r}")
        elif action == "invalid_tool_call":
            c_invalid += 1
        if item.get("forbidden_path") is True:
            c_forbid += 1

    if (c_tool, c_list, c_search, c_read, c_invalid, c_forbid) != (
        rec["n_tool_calls"],
        rec["n_list_files"],
        rec["n_search_code"],
        rec["n_read_file"],
        rec["n_invalid_tool_calls"],
        rec["n_forbidden_path_attempts"],
    ):
        raise A1ValidationError(f"{ctx} ({vid}): yorunge sayaclari ozet sayaclarla uyusmuyor")
    if traj[-1]["response"] != rec["response"]:
        raise A1ValidationError(f"{ctx} ({vid}): son adim yaniti record['response'] ile uyusmuyor")

    for span in rec["context"]:
        if (
            not isinstance(span, list)
            or len(span) != 3
            or not isinstance(span[0], str)
            or not _is_exact_int(span[1])
            or not _is_exact_int(span[2])
            or span[1] < 1
            or span[2] < span[1]
        ):
            raise A1ValidationError(f"{ctx} ({vid}): gecersiz context araligi: {span!r}")


def _validate_a1_arm(
    output_path: Path,
    usable_set: set[str],
    *,
    expected_provider: str,
    experiment_name: str = EXPERIMENT_NAME,
    allow_bare_json: bool = False,
) -> dict[str, Any]:
    out_rows, outputs_sha = _read_jsonl_strict(output_path, f"{experiment_name} cikti")
    seen_vids: set[str] = set()
    arm_env: tuple[str, str, str] | None = None
    n_length = 0
    n_empty = 0
    total_calls = 0
    total_prompt = 0
    total_completion = 0
    total_compacted = 0
    total_tool_calls = 0
    total_bare_json = 0

    for lineno, rec in out_rows:
        ctx = f"{output_path}:{lineno}"
        vid = rec.get("vuln_id")
        if not isinstance(vid, str) or not vid:
            raise A1ValidationError(f"{ctx}: gecersiz veya eksik vuln_id: {vid!r}")
        sample_idx = rec.get("sample_idx")
        if not _is_exact_int(sample_idx) or sample_idx != 0:
            raise A1ValidationError(f"{ctx} ({vid}): sample_idx={sample_idx!r} != 0")
        if vid in seen_vids:
            raise A1ValidationError(f"{ctx} ({vid}): yinelenen vuln_id kaydi")
        if vid not in usable_set:
            raise A1ValidationError(f"{ctx} ({vid}): usable32 disi vuln_id")
        seen_vids.add(vid)

        row_env = _validate_common_record(rec, ctx, vid, expected_provider=expected_provider)
        if arm_env is None:
            arm_env = row_env
        elif row_env != arm_env:
            raise A1ValidationError(f"{ctx} ({vid}): kol ici ortam farkli ({row_env} != {arm_env})")

        _validate_a1_trajectory(rec, ctx, vid, allow_bare_json=allow_bare_json)
        if rec["finish_reason"] == "length":
            n_length += 1
        if not rec["response"].strip():
            n_empty += 1
        total_calls += rec["n_agent_steps"]
        total_prompt += rec["prompt_tokens"]
        total_completion += rec["completion_tokens"]
        total_compacted += rec["context_compacted"]
        total_tool_calls += rec["n_tool_calls"]
        if allow_bare_json:
            total_bare_json += rec["n_bare_json_tool_calls"]

    missing = sorted(usable_set - seen_vids)
    if missing:
        raise A1ValidationError(f"{output_path}:1: eksik usable32 kayitlari: {missing}")

    assert arm_env is not None
    summary: dict[str, Any] = {
        "status": "ok",
        "arm": experiment_name,
        "experiment": experiment_name,
        "n": len(usable_set),
        "n_calls": total_calls,
        "prompt_tokens": total_prompt,
        "completion_tokens": total_completion,
        "total_tokens": total_prompt + total_completion,
        "finish_length": n_length,
        "empty_response": n_empty,
        "context_compacted": total_compacted,
        "model_revision": arm_env[0],
        "vllm_version": arm_env[1],
        "torch_version": arm_env[2],
        "outputs_sha256": outputs_sha,
    }
    if allow_bare_json:
        summary["tool_call_parser"] = TOOL_CALL_PARSER_P2
        summary["n_tool_calls"] = total_tool_calls
        summary["n_bare_json_tool_calls"] = total_bare_json
    return summary


def check_week10_outputs(
    outputs_dir: str | Path | None = None,
    *,
    usable32_path: str | Path = Path("data/scan/usable32.txt"),
    prompts_dir: str | Path | None = None,
    arms: Sequence[str] = ("w10-loc-naive-t0", EXPERIMENT_NAME),
    output_paths: Mapping[str, str | Path] | None = None,
    prompt_paths: Mapping[str, str | Path] | None = None,
    require_env_match: bool = True,
    expected_provider: str = DEFAULT_PROVIDER,
) -> dict[str, Any]:
    """Week 10 naive, `w10-agent-a1-t0` ve `w10-agent-a1-t0-p2` Kaggle cikti JSONL paketlerini denetler."""
    if not arms:
        raise A1ValidationError("En az bir Week 10 kolu belirtilmeli")
    seen_arms: set[str] = set()
    for arm in arms:
        if arm not in VALID_WEEK10_ARMS:
            raise A1ValidationError(
                f"Desteklenmeyen Week 10 kolu: {arm!r} (gecerli: {VALID_WEEK10_ARMS})"
            )
        if arm in seen_arms:
            raise A1ValidationError(f"Yinelenen kol: {arm!r}")
        seen_arms.add(arm)

    usable_ids = load_usable_ids(usable32_path)
    if len(usable_ids) != 32:
        raise A1ValidationError(
            f"{usable32_path}: tam 32 ornek bekleniyor, bulunan={len(usable_ids)}"
        )
    usable_set = set(usable_ids)

    odir = Path(outputs_dir) if outputs_dir is not None else None
    pdir = Path(prompts_dir) if prompts_dir is not None else None
    out_map = dict(output_paths or {})
    prompt_map = dict(prompt_paths or {})

    arm_summaries: dict[str, dict[str, Any]] = {}
    envs: list[tuple[str, tuple[str, str, str]]] = []
    for arm in arms:
        if arm in out_map:
            out_path = Path(out_map[arm])
        elif odir is not None:
            out_path = odir / f"outputs_{arm}.jsonl"
        else:
            raise A1ValidationError(f"{arm} icin outputs_dir veya output_paths verilmedi")

        if arm in NAIVE_ARMS:
            if arm in prompt_map:
                ppath = Path(prompt_map[arm])
            elif pdir is not None:
                ppath = pdir / NAIVE_ARMS[arm][3]
            else:
                raise A1ValidationError(f"{arm} icin prompts_dir veya prompt_paths verilmedi")
            summary = _validate_naive_arm(
                arm, out_path, ppath, usable_set, expected_provider=expected_provider
            )
        elif arm == EXPERIMENT_NAME_P2:
            summary = _validate_a1_arm(
                out_path,
                usable_set,
                expected_provider=expected_provider,
                experiment_name=EXPERIMENT_NAME_P2,
                allow_bare_json=True,
            )
        else:
            summary = _validate_a1_arm(
                out_path,
                usable_set,
                expected_provider=expected_provider,
                experiment_name=EXPERIMENT_NAME,
                allow_bare_json=False,
            )

        arm_summaries[arm] = summary
        envs.append((arm, (summary["model_revision"], summary["vllm_version"], summary["torch_version"])))

    primary_envs = [(a, e) for a, e in envs if a != EXPERIMENT_NAME_P2]
    p2_envs = [(a, e) for a, e in envs if a == EXPERIMENT_NAME_P2]

    env_cross_checked = len(envs) > 1
    env_matched = True
    warnings_list: list[str] = []

    if len(primary_envs) > 1:
        arm0, env0 = primary_envs[0]
        for arm_k, env_k in primary_envs[1:]:
            if env_k != env0:
                env_matched = False
                if require_env_match:
                    raise A1ValidationError(
                        f"Kollar arasi ortam uyusmuyor ({arm0}={env0}, {arm_k}={env_k})"
                    )

    if p2_envs and primary_envs:
        # -p2 ayri Kaggle oturumunda kosar: surum farki hata degil, acik uyari olarak raporlanir.
        p2_arm, p2_env = p2_envs[0]
        ref_arm, ref_env = primary_envs[0]
        if p2_env != ref_env:
            env_matched = False
            warnings_list.append(
                f"UYARI: {p2_arm} ayri oturum ortami ana kollardan farkli "
                f"({ref_arm}={ref_env}, {p2_arm}={p2_env})"
            )

    first_env = primary_envs[0][1] if primary_envs else envs[0][1]
    result: dict[str, Any] = {
        "status": "ok",
        "n_usable": len(usable_ids),
        "arms": arm_summaries,
        "env": {
            "model": MODEL_NAME,
            "model_revision": first_env[0],
            "vllm_version": first_env[1],
            "torch_version": first_env[2],
        },
        "env_cross_checked": env_cross_checked,
        "env_matched": env_matched,
    }
    if warnings_list:
        result["warnings"] = warnings_list
    return result


def format_week10_check_lines(summary: Mapping[str, Any]) -> list[str]:
    """`check_week10_outputs` sonucunu CLI ozet satirlarina donusturur."""
    lines: list[str] = []
    for arm, info in summary["arms"].items():
        n = info["n"]
        bare_part = (
            f", bare_json={info['n_bare_json_tool_calls']}/{info['n_tool_calls']}"
            if "n_bare_json_tool_calls" in info
            else ""
        )
        lines.append(
            f"OK {arm}: {n}/{n}, calls={info['n_calls']}{bare_part}, "
            f"tokens={info['prompt_tokens']}+{info['completion_tokens']}={info['total_tokens']}, "
            f"finish_length={info['finish_length']}/{n}, empty={info['empty_response']}/{n}"
        )
    for w in summary.get("warnings", ()):
        lines.append(w if str(w).startswith("UYARI:") else f"UYARI: {w}")
    lines.append(
        f"OK env: env_cross_checked={summary['env_cross_checked']}, env_matched={summary['env_matched']}"
    )
    return lines


def write_week10_check_summary(summary: Mapping[str, Any], out_path: str | Path) -> Path:
    path = Path(out_path)
    payload = (json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    _write_atomic(path, payload)
    return path
