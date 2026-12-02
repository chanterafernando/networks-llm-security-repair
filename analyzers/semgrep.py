# analyzers/semgrep.py
"""Semgrep as a SECONDARY analyzer (Section 4.9).

Counts findings before (vulnerable project) and after (patched candidate).
Zero findings does not prove a repair; these values never change verified_repair.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from models import AnalyzerResult

EXCLUDES = [".venv", "venv", "backported_support", "backported_tests", ".git", "build", "dist", "*.egg-info"]


class SemgrepAnalyzer:
    name = "semgrep"

    def __init__(self, raw_dir: Path, config: str = "auto", timeout_s: int = 900):
        self.raw_dir = Path(raw_dir)
        self.config = config
        self.timeout_s = timeout_s

    def _count(self, target: Path, out_json: Path) -> Optional[int]:
        # --no-git-ignore: the candidate copy lives inside vul4py/runs/, which Vul4Py's .gitignore
        # excludes; without it Semgrep would silently scan zero files.
        cmd = ["semgrep", f"--config={self.config}", "--json", "--quiet", "--jobs", "1", "--no-git-ignore"]
        for e in EXCLUDES:
            cmd += ["--exclude", e]
        cmd.append(str(target))
        try:
            cp = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout_s)
        except subprocess.TimeoutExpired:
            out_json.write_text(json.dumps({"error": "timeout"}), encoding="utf-8")
            return None
        out_json.write_text(cp.stdout or json.dumps({"error": cp.stderr[-2000:]}), encoding="utf-8")
        try:
            data = json.loads(cp.stdout)
        except Exception:
            return None
        if not data.get("paths", {}).get("scanned"):
            return None          # nothing was scanned: report "unknown", never a misleading 0
        return len(data["results"])

    def run(self, original_dir: Path, candidate_dir: Optional[Path], case_id: str = "case") -> AnalyzerResult:
        if not shutil.which("semgrep"):
            return AnalyzerResult(self.name, {"semgrep_findings_before": None,
                                              "semgrep_findings_after": None,
                                              "error": "semgrep_not_installed"})
        out = self.raw_dir / case_id
        out.mkdir(parents=True, exist_ok=True)
        before = self._count(original_dir, out / "semgrep_before.json")
        after = self._count(candidate_dir, out / "semgrep_after.json") if candidate_dir else None
        return AnalyzerResult(self.name, {"semgrep_findings_before": before,
                                          "semgrep_findings_after": after})
