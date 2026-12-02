# benchmarks/vul4py.py
"""Vul4Py adapter (Section 4.5).

This is the ONLY module that knows Vul4Py's file layout and commands:
  workspaces/<ID>/{vulnerable,fixed,meta.json}, workspaces/scan_report.tsv,
  scripts/vul4py.py (scan) and scripts/evaluate.py (official evaluator,
  extended for the midterm with A/F/S/V/FA and incomplete handling).

It exposes only vulnerable/ to the rest of the system; fixed/ is never read.
"""
from __future__ import annotations

import csv
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List

from models import EvaluationResult

IGNORE = shutil.ignore_patterns(".venv", "__pycache__", ".pytest_cache", ".git",
                                "backported_tests", "backported_support", "*.egg-info")
SKIP_DIRS = {".venv", "venv", ".git", "__pycache__", ".pytest_cache", "build", "dist",
             "backported_tests", "backported_support"}


class Vul4PyAdapter:
    name = "vul4py"

    def __init__(self, root: Path, agent: str = "student"):
        self.root = Path(root).resolve()
        self.workspaces = self.root / "workspaces"
        self.agent = agent
        self.runs_root = self.root / "runs"
        self.runs = self.runs_root / agent

    # ---------------- case selection ----------------
    def _scan_status(self) -> dict:
        report = self.workspaces / "scan_report.tsv"
        if not report.exists():
            return {}
        with open(report, encoding="utf-8") as f:
            return {r["cve_id"]: r["status"] for r in csv.DictReader(f, delimiter="\t")}

    def valid_cases(self) -> List[str]:
        """Only cases whose scan status is OK."""
        return sorted(cid for cid, st in self._scan_status().items() if st == "OK")

    def status(self, case_id: str) -> str:
        if not (self.workspaces / case_id / "meta.json").exists():
            return "NOT_PREPARED"
        return self._scan_status().get(case_id, "NOT_SCANNED")

    def validate_case(self, case_id: str) -> str:
        """Run Vul4Py's oracle sanity check for one case, then restore vulnerable/."""
        if not (self.workspaces / case_id / "meta.json").exists():
            return "NOT_PREPARED"
        subprocess.run([sys.executable, "scripts/vul4py.py", "--workspace-root", "workspaces",
                        "scan", "--jobs", "1", "--only", case_id], cwd=self.root)
        self.prepare(case_id)
        return self.status(case_id)

    def prepare(self, case_id: str) -> None:
        """The scan overlays exploit tests into vulnerable/; put it back to its commit."""
        vdir = self.vulnerable_dir(case_id)
        if (vdir / ".git").exists():
            subprocess.run(["git", "-C", str(vdir), "checkout", "HEAD", "--", "."], capture_output=True)
            subprocess.run(["git", "-C", str(vdir), "clean", "-fdxq", "-e", ".venv"], capture_output=True)
        shutil.rmtree(vdir / "backported_support", ignore_errors=True)
        shutil.rmtree(vdir / "backported_tests", ignore_errors=True)

    # ---------------- what the LLM may see ----------------
    def vulnerable_dir(self, case_id: str) -> Path:
        return self.workspaces / case_id / "vulnerable"

    def source_files(self, case_id: str, mode: str = "relevant") -> List[Path]:
        vdir = self.vulnerable_dir(case_id)
        if mode == "relevant":
            meta = json.loads((self.workspaces / case_id / "meta.json").read_text(encoding="utf-8"))
            files = [vdir / p for p in meta.get("new_code_files", []) if (vdir / p).is_file()]
            if files:
                return files
        files = []
        for path in sorted(vdir.rglob("*.py")):
            rel = path.relative_to(vdir).as_posix()
            if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel.split("/")):
                continue
            files.append(path)
        return files

    def run_dir(self, case_id: str) -> Path:
        return self.runs / case_id

    # ---------------- verification ----------------
    def apply_patch(self, case_id: str, patch: str) -> EvaluationResult:
        """A_i: apply the frozen patch to a copy of the original project.

        The patch text is never edited. The copy (runs/<agent>/<ID>/candidate/) is
        kept for secondary analyzers; Vul4Py's evaluator builds its own copy.
        """
        rdir = self.run_dir(case_id)
        patch_file = rdir / "patch.diff"
        cand = rdir / "candidate"
        if cand.exists():
            shutil.rmtree(cand)
        if not patch.strip():
            return EvaluationResult(False, False, False, None, evidence={"apply": "empty patch"})
        shutil.copytree(self.vulnerable_dir(case_id), cand, ignore=IGNORE)
        cp = subprocess.run(["git", "apply", "--whitespace=nowarn", str(patch_file.resolve())],
                            cwd=cand, capture_output=True, text=True)
        detail = (cp.stdout + cp.stderr).strip() or "git apply ok"
        if cp.returncode != 0 and shutil.which("patch"):
            cp2 = subprocess.run(["patch", "-p1", "-i", str(patch_file.resolve())],
                                 cwd=cand, capture_output=True, text=True)
            if cp2.returncode == 0:
                cp, detail = cp2, "patch -p1 ok"
            else:
                detail += "\n" + (cp2.stdout + cp2.stderr).strip()
        if cp.returncode != 0:
            shutil.rmtree(cand, ignore_errors=True)
            return EvaluationResult(False, False, False, None, evidence={"apply": detail[-2000:]})
        return EvaluationResult(True, False, False, cand, evidence={"apply": detail[-2000:]})

    def evaluate(self, case_id: str, candidate_dir: Path) -> EvaluationResult:
        """S_i and F_i from the official Vul4Py evaluator (eval.json)."""
        env = dict(os.environ)
        subprocess.run([sys.executable, "scripts/evaluate.py", "--agent", self.agent,
                        "--vuln-id", case_id, "--runs", str(self.runs_root)],
                       cwd=self.root, env=env)
        return self.read_eval(case_id, candidate_dir)

    def read_eval(self, case_id: str, candidate_dir: Path | None = None) -> EvaluationResult:
        ev_path = self.run_dir(case_id) / "eval.json"
        if not ev_path.exists():
            return EvaluationResult(False, False, False, candidate_dir, complete=False,
                                    incomplete_reason="no_eval_json")
        ev = json.loads(ev_path.read_text(encoding="utf-8"))
        complete = ev.get("status") == "complete"
        return EvaluationResult(
            patch_applied=ev.get("A") == 1,
            security_test_pass=ev.get("S") == 1,
            functional_test_pass=ev.get("F") == 1,
            candidate_dir=candidate_dir,
            complete=complete,
            incomplete_reason="" if complete else ev.get("incomplete_reason", "unknown"),
            evidence={"eval_json": str(ev_path), "functional_rc": ev.get("functional_rc"),
                      "exploit_rc": ev.get("exploit_rc"), "apply": ev.get("apply_detail", "")},
        )
