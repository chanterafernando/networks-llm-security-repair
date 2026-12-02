# benchmarks/base.py
"""Benchmark interface (Section 4.4). The controller only talks to this protocol."""
from __future__ import annotations

from pathlib import Path
from typing import List, Protocol

from models import EvaluationResult


class BenchmarkAdapter(Protocol):
    name: str

    def valid_cases(self) -> List[str]: ...
    def status(self, case_id: str) -> str: ...                 # e.g. OK, UNEXPECTED, NOT_PREPARED
    def validate_case(self, case_id: str) -> str: ...          # runs the oracle sanity check, returns status
    def prepare(self, case_id: str) -> None: ...               # restore the original vulnerable tree
    def vulnerable_dir(self, case_id: str) -> Path: ...
    def source_files(self, case_id: str) -> List[Path]: ...    # files the LLM may see (vulnerable only)
    def run_dir(self, case_id: str) -> Path: ...               # where the frozen attempt is stored
    def apply_patch(self, case_id: str, patch: str) -> EvaluationResult: ...
    def evaluate(self, case_id: str, candidate_dir: Path) -> EvaluationResult: ...
