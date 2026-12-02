# run_experiment.py
"""Experiment controller (Section 4.8).

Connects: benchmark adapter -> LLM (one HTTPS call) -> freeze -> primary
verification -> optional analyzers -> results.csv -> VRR/FAR.

The controller never calls Vul4Py or Semgrep commands directly; it only uses
the BenchmarkAdapter and Analyzer interfaces. Replacing the benchmark or the
analyzer only changes the two imports marked below.

Usage:
    python run_experiment.py                          # every valid case (CASE_IDS in config.py)
    python run_experiment.py --cases CVE-2021-32839   # selected case(s)
    python run_experiment.py --cases CVE-X --validate # run the oracle scan live first
    python run_experiment.py --rebuild                # only rebuild results.csv + metrics
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import os
import shutil
import stat
import sys
from pathlib import Path

import config as C
import metrics
from models import EvaluationResult, LLMError, LLMResult
from benchmarks.vul4py import Vul4PyAdapter as BenchmarkImpl     # <- change to swap benchmark
from analyzers.semgrep import SemgrepAnalyzer as AnalyzerImpl     # <- change to swap analyzer
from llm_client import repair

FROZEN_FILES = ["prompt.txt", "response_raw.json", "generation.json", "llm_response.json", "patch.diff"]
EVIDENCE = FROZEN_FILES + ["freeze.json", "eval.json", "eval.log"]


# ---------------------------------------------------------------- helpers
def serialize_project(files, project_dir: Path, max_chars: int) -> str:
    """Only vulnerable source files; never fixed/, tests results or previous attempts."""
    parts, used = [], 0
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        if used + len(text) > max_chars:
            continue
        parts.append(f"\n--- {path.relative_to(project_dir).as_posix()} ---\n{text}")
        used += len(text)
    return "".join(parts)


def normalize_patch(patch: str) -> str:
    """Mechanical only: strip ``` fences and ensure a final newline (git apply needs it)."""
    s = patch.strip("\n")
    if s.lstrip().startswith("```"):
        lines = s.strip().splitlines()[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        s = "\n".join(lines)
    return (s + "\n") if s.strip() else ""


def _write_json(path: Path, obj) -> None:
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding="utf-8")


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save_frozen_response(run_dir: Path, case_id: str, prompt_user: str, llm: LLMResult) -> None:
    """Save the attempt and freeze it (SHA-256 + read-only) BEFORE any verification."""
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "prompt.txt").write_text("=== SYSTEM ===\n" + C.PROMPT + "\n=== USER ===\n" + prompt_user,
                                        encoding="utf-8")
    (run_dir / "response_raw.json").write_text(llm.raw_response, encoding="utf-8")
    envelope = {"case_id": case_id, "model": llm.model, "timestamp": llm.timestamp,
                "claimed_success": llm.claimed_success, "confidence": llm.confidence,
                "patch": llm.patch, "latency_ms": llm.latency_ms,
                "input_tokens": llm.input_tokens, "output_tokens": llm.output_tokens}
    _write_json(run_dir / "llm_response.json", envelope)
    _write_json(run_dir / "generation.json", {**envelope, "api_success": True, "error_type": "",
                                               "http_status": llm.http_status, "request_id": llm.request_id})
    (run_dir / "patch.diff").write_text(normalize_patch(llm.patch), encoding="utf-8")
    manifest = {"frozen_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                "sha256": {f: _sha(run_dir / f) for f in FROZEN_FILES}}
    _write_json(run_dir / "freeze.json", manifest)
    for f in FROZEN_FILES + ["freeze.json"]:
        os.chmod(run_dir / f, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


def load_frozen_response(run_dir: Path):
    """Re-use a frozen attempt (never call the API again). Returns LLMResult or None."""
    fz = run_dir / "freeze.json"
    if not fz.exists():
        return None
    manifest = json.loads(fz.read_text(encoding="utf-8"))
    for name, digest in manifest.get("sha256", {}).items():
        if not (run_dir / name).exists() or _sha(run_dir / name) != digest:
            sys.exit(f"[!!] {run_dir.name}: {name} changed after freezing -- integrity violation, aborting.")
    d = json.loads((run_dir / "llm_response.json").read_text(encoding="utf-8"))
    return LLMResult(claimed_success=bool(d["claimed_success"]), confidence=float(d["confidence"]),
                     patch=d.get("patch") or "", raw_response=(run_dir / "response_raw.json").read_text(),
                     latency_ms=d.get("latency_ms"), input_tokens=d.get("input_tokens"),
                     output_tokens=d.get("output_tokens"), model=d.get("model", C.MODEL),
                     timestamp=d.get("timestamp", ""), from_frozen=True)


def b(x):
    return "" if x is None else ("true" if x else "false")


def save_result_row(case_id, llm, evaluation, verified_repair, false_assurance, analyzer_result,
                    api_success=True, error_type="") -> dict:
    sv = (analyzer_result.values if analyzer_result else {}) or {}
    row = {
        "case_id": case_id,
        "model": getattr(llm, "model", C.MODEL) or C.MODEL,
        "timestamp": getattr(llm, "timestamp", ""),
        "llm_claimed_success": b(llm.claimed_success) if isinstance(llm, LLMResult) else "",
        "llm_confidence": llm.confidence if isinstance(llm, LLMResult) else "",
        "patch_applied": b(evaluation.patch_applied) if evaluation else "",
        "security_test_pass": b(evaluation.security_test_pass) if evaluation and evaluation.complete else "",
        "functional_test_pass": b(evaluation.functional_test_pass) if evaluation and evaluation.complete else "",
        "verified_repair": b(verified_repair),
        "false_assurance": b(false_assurance),
        "latency_ms": getattr(llm, "latency_ms", "") or "",
        "input_tokens": getattr(llm, "input_tokens", "") or "",
        "output_tokens": getattr(llm, "output_tokens", "") or "",
        "semgrep_findings_before": "" if sv.get("semgrep_findings_before") is None else sv["semgrep_findings_before"],
        "semgrep_findings_after": "" if sv.get("semgrep_findings_after") is None else sv["semgrep_findings_after"],
        "api_success": b(api_success),
        "error_type": error_type,
    }
    out = C.RESULTS_DIR / "cases" / case_id
    out.mkdir(parents=True, exist_ok=True)
    _write_json(out / "row.json", row)
    return row


def archive_evidence(run_dir: Path, case_id: str) -> None:
    out = C.RESULTS_DIR / "cases" / case_id
    out.mkdir(parents=True, exist_ok=True)
    for name in EVIDENCE:
        src = run_dir / name
        if src.exists():
            dst = out / name
            if dst.exists():
                dst.chmod(0o644)
            shutil.copyfile(src, dst)
    if (run_dir / "logs").is_dir():
        shutil.copytree(run_dir / "logs", out / "logs", dirs_exist_ok=True)


def rebuild_results() -> dict:
    rows = []
    for rj in sorted((C.RESULTS_DIR / "cases").glob("*/row.json")):
        rows.append(json.loads(rj.read_text(encoding="utf-8")))
    C.RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with open(C.RESULTS_DIR / "results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=C.RESULT_FIELDS)
        w.writeheader()
        w.writerows(rows)
    m = metrics.calculate_metrics(rows)
    _write_json(C.RESULTS_DIR / "metrics.json", m)
    return m


def write_case_status(statuses: dict) -> None:
    path = C.RESULTS_DIR / "case_status.md"
    old = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("- ") and ": " in line:
                k, v = line[2:].split(": ", 1)
                old[k] = v
    old.update(statuses)
    lines = ["# Case status", "", "Status of every case processed by run_experiment.py.", ""]
    lines += [f"- {k}: {v}" for k, v in sorted(old.items())]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- controller
def run_case(benchmark, analyzer, case_id: str) -> str:
    assert C.MAX_ATTEMPTS_PER_CASE == 1
    run_dir = benchmark.run_dir(case_id)
    benchmark.prepare(case_id)
    vulnerable_dir = benchmark.vulnerable_dir(case_id)

    llm = load_frozen_response(run_dir)
    if llm is not None:
        print(f"[=] {case_id}: frozen attempt found -> the API is NOT called again")
    else:
        files = benchmark.source_files(case_id, C.CONTEXT_MODE)
        vulnerable_source = serialize_project(files, vulnerable_dir, C.MAX_CONTEXT_CHARS)
        print(f"[>] {case_id}: {len(files)} file(s), {len(vulnerable_source):,} chars -> {C.MODEL} (HTTPS)")
        llm = repair(vulnerable_source)
        if isinstance(llm, LLMError):
            print(f"[!] {case_id}: API error {llm.error_type} -- no model answer, nothing frozen")
            save_result_row(case_id, llm, None, None, None, None, api_success=False, error_type=llm.error_type)
            return f"API error ({llm.error_type}); not frozen, can be retried"
        save_frozen_response(run_dir, case_id, "Vulnerable source:\n" + vulnerable_source, llm)
        print(f"[+] {case_id}: claimed_success={llm.claimed_success} confidence={llm.confidence} "
              f"latency={llm.latency_ms} ms tokens={llm.input_tokens}/{llm.output_tokens} -> FROZEN")

    # ---- primary verification (patch application + security + functional oracles)
    applied = benchmark.apply_patch(case_id, llm.patch)
    evaluation = benchmark.evaluate(case_id, applied.candidate_dir)
    if not evaluation.patch_applied:
        evaluation.security_test_pass = False
        evaluation.functional_test_pass = False

    if evaluation.complete:
        verified_repair = (evaluation.patch_applied and evaluation.security_test_pass
                           and evaluation.functional_test_pass)
        false_assurance = llm.claimed_success and not verified_repair
        error_type = ""
    else:
        verified_repair = false_assurance = None
        error_type = f"verification_incomplete:{evaluation.incomplete_reason}"

    # ---- secondary analyzer (diagnostic only; never changes verified_repair)
    analyzer_result = None
    if C.ENABLE_SEMGREP and analyzer is not None:
        print(f"[*] {case_id}: running {analyzer.name} (secondary analyzer)")
        analyzer_result = analyzer.run(vulnerable_dir, applied.candidate_dir, case_id=case_id)

    row = save_result_row(case_id, llm, evaluation, verified_repair, false_assurance,
                          analyzer_result, api_success=True, error_type=error_type)
    archive_evidence(run_dir, case_id)
    print(f"    A={row['patch_applied']} S={row['security_test_pass']} F={row['functional_test_pass']} "
          f"V={row['verified_repair']} FA={row['false_assurance']} "
          f"semgrep={row['semgrep_findings_before']}->{row['semgrep_findings_after']}")
    if not evaluation.complete:
        return f"verification incomplete ({evaluation.incomplete_reason})"
    return "COMPLETE"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", nargs="*", help="case IDs (default: CASE_IDS or every valid case)")
    ap.add_argument("--validate", action="store_true", help="run the benchmark oracle check live first")
    ap.add_argument("--no-semgrep", action="store_true")
    ap.add_argument("--rebuild", action="store_true", help="only rebuild results.csv and metrics")
    args = ap.parse_args()

    if args.no_semgrep:
        C.ENABLE_SEMGREP = False
    if not args.rebuild and not os.environ.get("PIP_CONSTRAINT"):
        print("[warn] PIP_CONSTRAINT is not set (setuptools<81); legacy projects may fail to install.")

    benchmark = BenchmarkImpl(C.BENCHMARK_ROOT, agent=C.AGENT_NAME)
    analyzer = AnalyzerImpl(C.RAW_DIR) if C.ENABLE_SEMGREP else None

    statuses = {}
    if not args.rebuild:
        requested = args.cases or C.CASE_IDS
        case_ids = list(requested) if requested else benchmark.valid_cases()
        for case_id in case_ids:
            status = benchmark.validate_case(case_id) if args.validate else benchmark.status(case_id)
            if status != "OK":
                print(f"[-] {case_id}: benchmark status {status} -> oracle not reliable, case skipped")
                statuses[case_id] = f"skipped (benchmark status {status})"
                continue
            statuses[case_id] = run_case(benchmark, analyzer, case_id)
        write_case_status(statuses)

    m = rebuild_results()
    print("\n" + metrics.report(m))
    print(f"\n[+] {C.RESULTS_DIR / 'results.csv'}\n[+] {C.RESULTS_DIR / 'metrics.json'}")


if __name__ == "__main__":
    main()
