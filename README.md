# AEGIS

**English** | [Türkçe](README.tr.md)

AEGIS (*Analysis-guided, Exploit-Grounded Iterative Security repair*) is an
undergraduate thesis project that studies how large language models (LLMs) repair
security vulnerabilities in Python projects. It uses the [Vul4Py](https://github.com/tabudz/vul4py)
dataset: each sample has a vulnerable (`vulnerable/`) and a fixed (`fixed/`) source
tree, functional tests, and an exploit test that triggers the vulnerability. The
model (Qwen2.5-Coder-32B, served with vLLM on Kaggle) produces SEARCH/REPLACE edits;
the edits are turned into a patch and evaluated in a container against the
functional and exploit tests. The second pillar of the project is hardening the
exploit test with payload mutations (the variant acceptance gate), so that a patch
that only blocks the single original exploit input can be detected.

Most documentation, code comments and the docs in `docs/` are written in Turkish.

## Directory layout

```
aegis/            Shared library: prompt generation (prompting), SEARCH/REPLACE
                  parsing and application (edits), SQLite schema (db), payload
                  eligibility (eligibility), variant acceptance gate (variant_gate)
scripts/          Main pipeline scripts (order below)
scripts/diag/     One-off diagnostic scripts (not needed by the pipeline)
kaggle/           Generation cells pasted into a Kaggle notebook (generate*.py)
patches/          Our oracle changes on top of Vul4Py (patch file)
data/             Inputs/outputs; prompts/, scan/, results/, payloads/, variants/,
                  oracle_validity/ and summary files are tracked
                  (aegis.db, export/, outputs/, runs/, stage/, evals/, vul4py/ stay local)
docs/             Project plan, mutation catalogue, weekly experiment and run notes (Turkish)
tests/            Unit tests (pytest)
```

## Setup

### Local (Windows/Linux host)

The host only runs prompt generation, processing of Kaggle outputs, database
operations, summaries and unit tests.

```bash
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt   # Linux: .venv/bin/python
```

### Vul4Py

Vul4Py is cloned under `data/vul4py/` and is **not added** to this repository (it
has no license). Our oracle changes (`fork --clean-tests`, `functional_exclusions`,
`backport_test_fixtures`, decision fields in `evaluate.py`) are kept in
`patches/vul4py_oracle_v2.patch`. For cloning, the base commit and applying the
patch, see [patches/README.md](patches/README.md).

### Container and `AEGIS_VUL4PY_ROOT`

Everything that runs tests (scan, evaluation, variant gate) runs in a container
built from Vul4Py's `Dockerfile`. The Dockerfile fixes the working directory at
`/mnt/data/ngoctanbui/vul4py/vul4py_v2` (the conda environment scripts embed
absolute paths, so the path is the same inside and outside). The Vul4Py clone is
mounted at this path.

Container scripts read this root from the `AEGIS_VUL4PY_ROOT` environment variable;
if it is not set, the path above is the default, so no setting is needed inside the
container. To run elsewhere:

```bash
export AEGIS_VUL4PY_ROOT=/path/to/vul4py
```

Scripts that use this variable: `controls.py`, `gold_control.py`, `stage_controls.sh`,
`run_eval_jobs.sh`, `fetch_evals.sh`, `probe_old_tests_on_fixed.py` and the container
scripts under `scripts/diag/`. `export_workspaces.py`,
`extract_exploit_candidates.py` and `run_variant_gate.py` take the root through the
`--workspace-root` argument; `autofix_deps.py` and `auto_skip_func.py` assume they
are run from the `scripts/` directory of the Vul4Py root.

## End-to-end reproduction

Each step is marked **[K]** = in the container (Turkish *konteyner*), **[H]** = on the
host, **[Kaggle]** = in a Kaggle notebook. Intermediate files are copied between the
container and the host by hand (`docker cp` etc.).

### 1. Scan and health check [K]

```bash
python3 scripts/vul4py.py --workspace-root workspaces scan --jobs 8    # Vul4Py's own script
python3 scripts/autofix_deps.py --report workspaces/scan_report.tsv  # missing test dependencies
python3 scripts/auto_skip_func.py                                    # noisy tests that also fail on fixed/
python3 scripts/apply_overrides.py && python3 scripts/vul4py.py --workspace-root workspaces scan --only <id,...>
```

The final scan report is copied to the host as `data/scan/scan_report_final_v2.tsv`;
its `status=OK` rows are the denominator in all later steps.
`scripts/probe_old_tests_on_fixed.py` [K] is the criterion for the M4
`functional_exclusions` lists: it runs the old baseline tests against the real fix
and finds the tests that the fix itself invalidates.

### 2. Export and prompt generation

```bash
python3 scripts/export_workspaces.py --workspace-root workspaces --out export.jsonl  # [K] -> data/export/export.jsonl
python scripts/fetch_advisories.py         # [H] OSV advisories -> data/advisories/
python scripts/build_prompts.py            # [H] -> data/prompts/baseline_direct_v2.jsonl
python scripts/make_run_prompts.py         # [H] -> data/prompts/baseline_direct_v2_healthy.jsonl (pass@k)
```

### 3. Patch generation [Kaggle]

`data/prompts/*.jsonl` is uploaded as a Kaggle Dataset; `kaggle/generate.py` is run
as a single cell after the model loading cell and writes
`/kaggle/working/outputs_<TAG>.jsonl`. These files are downloaded into `data/outputs/`.

### 4. Processing outputs [H]

```bash
python scripts/ingest_outputs.py --outputs data/outputs/outputs_<TAG>.jsonl \
    --experiment baseline-direct-v2-t0 --prompt-version direct-v2
```

SEARCH/REPLACE blocks are parsed, turned into a patch (`data/runs/<experiment>/<id>/patch.diff`)
and written to `data/aegis.db`; edits that cannot be applied get an `edit_*` decision.

### 5. Evaluation

```bash
python scripts/stage_eval_jobs.py --prefix v2_    # [H] -> data/stage/<agent>/<id>/patch.diff + jobs.txt
# the contents of data/stage/ are copied to $AEGIS_VUL4PY_ROOT/runs/ in the container
bash scripts/run_eval_jobs.sh                     # [K] runs/jobs.txt, 4 in parallel, 600 s per job
bash scripts/fetch_evals.sh v2_                   # [K] -> /tmp/evals_out (data/evals/ on the host)
```

On a timeout or crash `run_eval_jobs.sh` writes a fallback `eval.json`
(`apply_ok: null`, `notes: "timeout: ..."`); these are recorded as `fail_timeout`.

Control patches for pipeline validation (optional) [K]:
`python3 scripts/controls.py ID...` (gold2 + noop) → `bash scripts/stage_controls.sh <id_list> v2_`
→ `run_eval_jobs.sh`; on the host `python scripts/summarize_controls.py --gold v2_gold --noop v2_noop`
(expected: gold → plausible, noop → fail_exploit).

### 6. Loading results into the database and summary [H]

```bash
python scripts/ingest_evals.py --evals data/evals/v2_qwen_direct --experiment baseline-direct-v2-t0
python scripts/summarize_baseline.py --oracle-version v2     # pass@1 / pass@4, decision distribution
python scripts/export_results_tsv.py --oracle-version v2     # -> data/results/evaluations_v2.tsv (tracked)
```

Maintenance scripts (they modify the database, back it up first):
`relabel_oracle_versions.py`, `supersede_oracle_rows.py`.

### 7. Variant acceptance gate

```bash
python3 scripts/extract_exploit_candidates.py --workspace-root workspaces \
    --ids usable32.txt --out exploit_candidates.json --tsv exploit_candidates.tsv   # [K]
python scripts/classify_payload_eligibility.py                                      # [H] payload_annotations.json -> payload_coverage.tsv
python3 scripts/run_variant_gate.py --workspace-root "$AEGIS_VUL4PY_ROOT/workspaces" \
    --out /tmp/gate_pilot_results.json --which pilot                                # [K] pilot | catalog | rest
python scripts/reclassify_gate_results.py data/payloads/gate_*_results.json         # [H] no container needed
```

`payload_annotations.json` is prepared by hand from the candidate list, with a
rationale for each entry; see `docs/AEGIS_Mutasyon_Katalogu.md` for details.

## Diagnostic scripts

The scripts under `scripts/diag/` were each written once to investigate a specific
problem (log summaries, fixture/overlap scans, killing stuck processes, partial
reruns). The main pipeline does not depend on them; most run in the container and
document their usage at the top of the file.

## Tests

```bash
.venv/Scripts/python.exe -m pytest -q
```

The tests need neither the container nor Vul4Py.

## Acknowledgements

This project builds on the [Vul4Py](https://github.com/tabudz/vul4py) dataset and
evaluation infrastructure. Vul4Py's source code is not copied into this repository;
the patch file under `patches/` contains only our oracle changes. We thank the
authors of Vul4Py for preparing and publishing it.
